using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using GerenciamentoMecanica.Observability;
using GerenciamentoMecanica.Serverless.EmailFunction.Observability;

namespace EmailFunctionTests;

[NonParallelizable]
public sealed class EmailSignalExportTests
{
    [Test]
    public async Task EmailFailureIsExportedThroughTheLocalCollectorWithNoMessageContentOrMetricIds()
    {
        await using var receiver = new HttpEndpoint();
        var values = new Dictionary<string, string> { ["Telemetry__Enabled"] = "true", ["OTEL_EXPORTER_OTLP_ENDPOINT"] = receiver.Url, ["Runtime__Environment"] = "hom" };
        using var telemetry = EmailTelemetry.Create(name => values.GetValueOrDefault(name))!;
        var order = Guid.NewGuid(); var message = Guid.NewGuid();
        OperationSignals.Record("email.send", "retry_scheduled", attempt: 2, orderId: order, messageId: message, logger: telemetry.Logger);
        telemetry.Flush(EmailTestData.Context());
        foreach (var signal in new[] { "traces", "metrics", "logs" })
        {
            var body = string.Join("", receiver.Requests.Where(x => x.Path == "/v1/" + signal).Select(x => Encoding.UTF8.GetString(x.Body)));
            Assert.That(body, Does.Contain("mecanica-email").And.Contain("email.send").And.Contain("retry_scheduled"), signal);
            if (signal == "metrics") Assert.That(body, Does.Contain(OperationSignals.TechnicalFailures).And.Not.Contain(order.ToString()).And.Not.Contain(message.ToString()));
            else Assert.That(body, Does.Contain(order.ToString()).And.Contain(message.ToString()));
        }
        Assert.That(receiver.Requests.All(x => x.ApiKey is null), Is.True);
    }

    [Test]
    public async Task MessageProcessingReachesTheExporterWithSanitizedIdentifiers()
    {
        await using var receiver = new HttpEndpoint();
        var values = new Dictionary<string, string> { ["Telemetry__Enabled"] = "true", ["OTEL_EXPORTER_OTLP_ENDPOINT"] = receiver.Url, ["Runtime__Environment"] = "hom" };
        using var telemetry = EmailTelemetry.Create(name => values.GetValueOrDefault(name))!;
        var message = Guid.NewGuid();
        var order = Guid.NewGuid();
        using (var activity = InboxTelemetry.Start("00-11111111111111111111111111111111-2222222222222222-01", Guid.NewGuid().ToString(), linkParent: true))
        {
            Assert.That(activity, Is.Not.Null);
            InboxTelemetry.Identify(message, order);
            activity!.SetTag("email", "PRIVATE_DO_NOT_EXPORT");
            activity.AddBaggage("private", "PRIVATE_DO_NOT_EXPORT");
            InboxTelemetry.Finish(activity, "acknowledged");
        }
        telemetry.Flush(EmailTestData.Context());
        var body = string.Join("", receiver.Requests.Where(item => item.Path == "/v1/traces").Select(item => Encoding.UTF8.GetString(item.Body)));
        Assert.That(body, Does.Contain("sqs process").And.Contain(message.ToString()).And.Contain(order.ToString()));
        Assert.That(body, Does.Not.Contain("PRIVATE_DO_NOT_EXPORT"));
    }

    private sealed record ReceivedSignal(string Path, byte[] Body, string? Traceparent, string? Tracestate, string? Baggage, string? ApiKey);
    private sealed class HttpEndpoint : IAsyncDisposable
    {
        private readonly HttpListener listener = new();
        private volatile bool stopping;
        private readonly Task loop;
        public string Url { get; }
        public ConcurrentQueue<ReceivedSignal> Requests { get; } = new();
        public HttpEndpoint()
        {
            using var socket = new TcpListener(IPAddress.Loopback, 0);
            socket.Start();
            var port = ((IPEndPoint)socket.LocalEndpoint).Port;
            socket.Stop();
            Url = $"http://127.0.0.1:{port}/";
            listener.Prefixes.Add(Url);
            listener.Start();
            loop = Task.Run(async () =>
            {
                while (listener.IsListening)
                {
                    HttpListenerContext context;
                    try { context = await listener.GetContextAsync(); } catch (Exception) when (stopping) { break; }
                    using var body = new MemoryStream();
                    await context.Request.InputStream.CopyToAsync(body);
                    Requests.Enqueue(new(context.Request.Url!.AbsolutePath, body.ToArray(), context.Request.Headers["traceparent"],
                        context.Request.Headers["tracestate"], context.Request.Headers["baggage"], context.Request.Headers["api-key"]));
                    context.Response.StatusCode = 200;
                    context.Response.ContentType = "application/x-protobuf";
                    context.Response.ContentLength64 = 0;
                    context.Response.Close();
                }
            });
        }
        public async ValueTask DisposeAsync() { stopping = true; listener.Stop(); await loop; listener.Close(); }
    }
}
