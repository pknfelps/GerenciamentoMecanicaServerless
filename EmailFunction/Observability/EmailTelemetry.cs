using Amazon.Lambda.Core;
using GerenciamentoMecanica.Observability;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.DependencyInjection;
using OpenTelemetry;
using OpenTelemetry.Exporter;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using System.Diagnostics;
using System.Reflection;

namespace GerenciamentoMecanica.Serverless.EmailFunction.Observability;

internal sealed class EmailTelemetry : IDisposable
{
    private readonly TracerProvider traces;
    private readonly MeterProvider metrics;
    private readonly ILoggerFactory logs;
    private readonly ServiceProvider services;
    private readonly LoggerProvider logProvider;
    internal ILogger Logger { get; }
    internal static readonly Lazy<EmailTelemetry?> Default = new(() =>
    {
        try { return Create(Environment.GetEnvironmentVariable); }
        catch { return null; } // A Collector configuration failure must not fail SMTP delivery.
    });

    internal static EmailTelemetry? Create(Func<string, string?> config)
    {
        if (config("Telemetry__Enabled") is null or "false") return null;
        if (config("Telemetry__Enabled") != "true") throw Invalid();
        foreach (var signal in new[] { "", "TRACES_", "METRICS_", "LOGS_" })
            if (!string.IsNullOrEmpty(config($"OTEL_EXPORTER_OTLP_{signal}HEADERS")) || signal.Length > 0 &&
                (config($"OTEL_EXPORTER_OTLP_{signal}ENDPOINT") is not null || config($"OTEL_EXPORTER_OTLP_{signal}PROTOCOL") is not null))
                throw Invalid();
        if (config("OTEL_EXPORTER_OTLP_PROTOCOL") is not (null or "http/protobuf") ||
            !Uri.TryCreate(config("OTEL_EXPORTER_OTLP_ENDPOINT"), UriKind.Absolute, out var endpoint) ||
            endpoint.Scheme is not ("http" or "https") || endpoint.UserInfo.Length > 0 || endpoint.Query.Length > 0 || endpoint.Fragment.Length > 0)
            throw Invalid();
        var environment = config("Runtime__Environment") ?? "local";
        if (environment is not ("local" or "hom" or "prd")) throw Invalid();
        return new(endpoint, environment);
    }

    private EmailTelemetry(Uri endpoint, string environment)
    {
        var metadata = typeof(EmailTelemetry).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+', 2).Last();
        var version = metadata is { Length: >= 40 } && metadata[..40].All(Uri.IsHexDigit) ? metadata[..40].ToLowerInvariant() : "local";
        var resource = ResourceBuilder.CreateEmpty().AddService("mecanica-email", serviceNamespace: "mecanica", serviceVersion: version,
            autoGenerateServiceInstanceId: false).AddTelemetrySdk().AddAttributes([new("deployment.environment.name", environment)]);
        OtlpExporterOptions Options(string signal) => new()
        {
            Endpoint = new Uri(endpoint.AbsoluteUri.TrimEnd('/') + "/v1/" + signal),
            Protocol = OtlpExportProtocol.HttpProtobuf, TimeoutMilliseconds = 100, Headers = null
        };
        traces = Sdk.CreateTracerProviderBuilder().SetResourceBuilder(resource).AddSource(OperationSignals.MeterName, InboxTelemetry.SourceName)
            .AddProcessor(new CleanSignalProcessor())
            .AddProcessor(new BatchActivityExportProcessor(new OtlpTraceExporter(Options("traces")), 256, 1000, 100, 32)).Build();
        metrics = Sdk.CreateMeterProviderBuilder().SetResourceBuilder(resource).AddMeter(OperationSignals.MeterName)
            .AddView("mecanica.operations.*", new MetricStreamConfiguration { TagKeys = ["operation", "outcome", "operational_state"] })
            .SetExemplarFilter(ExemplarFilterType.AlwaysOff)
            .AddReader(new PeriodicExportingMetricReader(new OtlpMetricExporter(Options("metrics")), 30000, 100)
                { TemporalityPreference = MetricReaderTemporalityPreference.Delta }).Build();
        var collection = new ServiceCollection();
        collection.AddLogging(builder => builder.AddOpenTelemetry(options =>
        {
            options.SetResourceBuilder(resource);
            options.IncludeScopes = false;
            options.IncludeFormattedMessage = false;
            options.AddProcessor(new BatchLogRecordExportProcessor(new OtlpLogExporter(Options("logs")), 256, 1000, 100, 32));
        }));
        services = collection.BuildServiceProvider();
        logs = services.GetRequiredService<ILoggerFactory>();
        logProvider = services.GetRequiredService<LoggerProvider>();
        Logger = logs.CreateLogger("OperationalSignals");
    }

    internal void Flush(ILambdaContext context)
    {
        var elapsed = Stopwatch.StartNew();
        foreach (var flush in new Func<int, bool>[] { traces.ForceFlush, metrics.ForceFlush,
            logProvider.ForceFlush })
        {
            var budget = Math.Min(500 - elapsed.Elapsed.TotalMilliseconds, context.RemainingTime.TotalMilliseconds - 500);
            if (budget < 100) break;
            try { flush((int)budget); } catch { /* No retry or private diagnostics. */ }
        }
    }

    public void Dispose() { traces.Dispose(); metrics.Dispose(); services.Dispose(); }
    private static InvalidOperationException Invalid() => new("Configuração de telemetria inválida.");

    private sealed class CleanSignalProcessor : BaseProcessor<Activity>
    {
        public override void OnEnd(Activity activity)
        {
            if (MessagingTraceSanitizer.Sanitize(activity)) return;
            foreach (var item in activity.Baggage.ToArray()) activity.SetBaggage(item.Key, null);
            activity.TraceStateString = null;
            activity.DisplayName = "operation result";
        }
    }
}
