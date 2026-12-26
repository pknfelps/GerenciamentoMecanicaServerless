using Amazon.Lambda.Core;
using Amazon.Lambda.Serialization.SystemTextJson;
using GerenciamentoMecanica.Serverless.EmailFunction.Configuration;
using GerenciamentoMecanica.Serverless.EmailFunction.Contracts;
using GerenciamentoMecanica.Serverless.EmailFunction.Smtp;
using System.Text.Json;
using GerenciamentoMecanica.Observability;
using GerenciamentoMecanica.Serverless.EmailFunction.Observability;
using System.Text.Json.Serialization;

namespace GerenciamentoMecanica.Serverless.EmailFunction;

// Preserve the private Invoke contract while giving the SQS poller its partial batch response.
public sealed class EventHandler
{
    private const int MaximumEventBytes = 6 * 1024 * 1024;
    private readonly Lazy<ISmtpEmailSender> sender;
    private readonly FunctionHandler invocation;

    public EventHandler() : this(() => new SmtpEmailSender(SmtpSettings.Load())) { }

    public EventHandler(Func<ISmtpEmailSender> senderFactory)
    {
        sender = new Lazy<ISmtpEmailSender>(senderFactory);
        invocation = new FunctionHandler(() => sender.Value) { FlushOnCompletion = false };
    }

    [LambdaSerializer(typeof(DefaultLambdaJsonSerializer))]
    public async Task<object> HandleAsync(Stream input, ILambdaContext context)
    {
        var telemetry = EmailTelemetry.Default.Value;
        try { return await HandleCoreAsync(input, context); }
        finally { telemetry?.Flush(context); }
    }

    private async Task<object> HandleCoreAsync(Stream input, ILambdaContext context)
    {
        using var budget = new CancellationTokenSource();
        var remaining = context.RemainingTime - TimeSpan.FromSeconds(1);
        if (remaining <= TimeSpan.Zero)
            throw new OperationCanceledException("Tempo insuficiente para processar o evento.");
        budget.CancelAfter(remaining < TimeSpan.FromSeconds(3) ? remaining : TimeSpan.FromSeconds(3));
        using var payload = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            var read = await input.ReadAsync(buffer, budget.Token);
            if (read == 0)
                break;
            if (payload.Length + read > MaximumEventBytes)
                throw new JsonException("Evento maior que o limite da Lambda.");
            await payload.WriteAsync(buffer.AsMemory(0, read), budget.Token);
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(payload.GetBuffer().AsMemory(0, checked((int)payload.Length)),
                new JsonDocumentOptions { MaxDepth = 32, AllowDuplicateProperties = false });
        }
        catch (JsonException)
        {
            return EmailResponse.Failure(EmailFailure.InvalidRequest);
        }
        using (document)
        {
            if (document.RootElement.ValueKind == JsonValueKind.Object &&
                document.RootElement.TryGetProperty("Records", out var records))
                return await ProcessBatchAsync(records, context, budget.Token);
        }
        payload.Position = 0;
        return await invocation.HandleAsync(payload, context);
    }

    private static string? ReadTraceParent(JsonElement record)
    {
        if (record.TryGetProperty("messageAttributes", out var attributes) && attributes.ValueKind == JsonValueKind.Object &&
            attributes.TryGetProperty("traceparent", out var attribute) && attribute.ValueKind == JsonValueKind.Object &&
            attribute.TryGetProperty("dataType", out var type) && type.ValueKind == JsonValueKind.String && type.GetString() == "String" &&
            attribute.TryGetProperty("stringValue", out var value) && value.ValueKind == JsonValueKind.String)
            return value.GetString();
        return null;
    }

    private async Task<EmailBatchResponse> ProcessBatchAsync(JsonElement records, ILambdaContext context,
        CancellationToken cancellationToken)
    {
        if (records.ValueKind != JsonValueKind.Array || records.GetArrayLength() is < 1 or > 10)
            throw new JsonException("Lote operacional inválido.");
        var failures = new List<EmailBatchFailure>();
        foreach (var record in records.EnumerateArray())
        {
            if (record.ValueKind != JsonValueKind.Object ||
                !record.TryGetProperty("messageId", out var identifier) || identifier.ValueKind != JsonValueKind.String ||
                identifier.GetString() is not { Length: > 0 and <= 128 } receipt ||
                !record.TryGetProperty("eventSource", out var source) || source.GetString() != "aws:sqs")
                throw new JsonException("Metadados SQS inválidos.");

            var traceParent = ReadTraceParent(record);
            using var activity = InboxTelemetry.Start(traceParent, receipt, linkParent: true);
            OperationalEmailSqsMessage? message = null;
            Exception? failure = null;
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                message = OperationalEmailSqsMessage.Read(record.GetProperty("body").GetString()
                    ?? throw new JsonException("Corpo SQS ausente."));
                InboxTelemetry.Identify(message.Envelope.MessageId, message.Envelope.OrderId);
                await sender.Value.SendAsync(message.Email, cancellationToken).WaitAsync(cancellationToken);
            }
            catch (Exception error)
            {
                failures.Add(new(receipt));
                failure = error;
            }
            InboxTelemetry.Finish(activity, failure is null ? "acknowledged" : "failed");
            var attempt = record.TryGetProperty("attributes", out var attributes) && attributes.ValueKind == JsonValueKind.Object &&
                attributes.TryGetProperty("ApproximateReceiveCount", out var count) && count.ValueKind == JsonValueKind.String &&
                int.TryParse(count.GetString(), out var receives) && receives > 0 ? receives : 1;
            var signalOutcome = failure is null ? attempt > 1 ? "recovered" : "succeeded" : "retry_scheduled";
            OperationSignals.Record("email.send", signalOutcome, attempt: attempt,
                orderId: message?.Envelope.OrderId, messageId: message?.Envelope.MessageId, logger: EmailTelemetry.Default.Value?.Logger);
            context.Logger.LogLine(JsonSerializer.Serialize(new
            {
                message = "Processamento de e-mail operacional concluído.",
                lambdaRequestId = context.AwsRequestId,
                sqs_message_id = receipt,
                message_id = message?.Envelope.MessageId,
                order_id = message?.Envelope.OrderId,
                message_type = message?.Envelope.MessageType ?? (failure as UnsupportedSqsSchemaVersionException)?.MessageType,
                schema_version = message?.Envelope.SchemaVersion ?? (failure as UnsupportedSqsSchemaVersionException)?.SchemaVersion,
                outcome = failure is null ? "captured" : "retry",
                operation = "email.send", signal_outcome = signalOutcome, attempt,
                trace_id = System.Diagnostics.Activity.Current?.TraceId.ToString(),
                span_id = System.Diagnostics.Activity.Current?.SpanId.ToString(),
                exceptionType = failure?.GetType().Name
            }));
        }
        return new(failures);
    }
}

public sealed record EmailBatchResponse([property: JsonPropertyName("batchItemFailures")] IReadOnlyList<EmailBatchFailure> Failures);
public sealed record EmailBatchFailure([property: JsonPropertyName("itemIdentifier")] string Identifier);
