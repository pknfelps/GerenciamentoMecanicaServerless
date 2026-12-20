using System.Text.Json.Nodes;
using GerenciamentoMecanica.Observability;
using GerenciamentoMecanica.SignalTesting;
using GerenciamentoMecanica.Serverless.EmailFunction;
using GerenciamentoMecanica.Serverless.EmailFunction.Smtp;
using GerenciamentoMecanica.Serverless.EmailFunction.Contracts;
using GerenciamentoMecanica.Serverless.EmailFunction.Observability;
using NSubstitute;

namespace EmailFunctionTests;

[NonParallelizable]
public sealed class OperationalEmailSignalTests
{
    [Test]
    public async Task SmtpFailureAndSuccessfulRedeliveryHaveDifferentSignalsAndNeverClaimOutboxFailure()
    {
        using var recording = new SignalRecording();
        var sender = Substitute.For<ISmtpEmailSender>();
        sender.SendAsync(Arg.Any<EmailRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException(new IOException("PRIVATE_SMTP_EMAIL_BODY")));
        var handler = new GerenciamentoMecanica.Serverless.EmailFunction.EventHandler(() => sender);
        var logger = Substitute.For<Amazon.Lambda.Core.ILambdaLogger>();
        var record = OperationalEmailHandlerTests.Record("same-message");
        record["attributes"] = new JsonObject { ["ApproximateReceiveCount"] = "1" };
        using (var first = OperationalEmailHandlerTests.Batch(record.DeepClone().AsObject()))
            Assert.That(((EmailBatchResponse)await handler.HandleAsync(first, EmailTestData.Context(logger))).Failures, Has.Count.EqualTo(1));
        sender.SendAsync(Arg.Any<EmailRequest>(), Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);
        record["attributes"]!["ApproximateReceiveCount"] = "2";
        using (var retry = OperationalEmailHandlerTests.Batch(record.DeepClone().AsObject()))
            Assert.That(((EmailBatchResponse)await handler.HandleAsync(retry, EmailTestData.Context(logger))).Failures, Is.Empty);
        Assert.That(recording.Count(OperationSignals.Events, "email.send", "retry_scheduled"), Is.EqualTo(1));
        Assert.That(recording.Count(OperationSignals.Events, "email.send", "recovered"), Is.EqualTo(1));
        Assert.That(recording.Count(OperationSignals.TechnicalFailures, "email.send"), Is.EqualTo(1));
        Assert.That(recording.Count(OperationSignals.TerminalFailures, "email.send"), Is.Zero);
        Assert.That(recording.Spans.SelectMany(x => x.TagObjects).Any(x => x.Value?.ToString()?.Contains("PRIVATE") == true), Is.False);
        recording.Evidence("email-smtp-recovered");
        foreach (var log in logger.ReceivedCalls().SelectMany(c => c.GetArguments()).OfType<string>())
        {
            Assert.That(log, Does.Not.Contain("PRIVATE_SMTP").And.Not.Contain("cliente@example.invalid"));
            TestContext.Out.WriteLine(log);
        }
    }

    [TestCase("OTEL_EXPORTER_OTLP_HEADERS", "api-key=PRIVATE")]
    [TestCase("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "https://example.invalid")]
    [TestCase("OTEL_EXPORTER_OTLP_ENDPOINT", "https://user:PRIVATE@example.invalid")]
    [TestCase("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")]
    public void ExportConfigurationRejectsCredentialsAndPerSignalOverrides(string key, string value)
    {
        var config = new Dictionary<string, string> { ["Telemetry__Enabled"] = "true", ["OTEL_EXPORTER_OTLP_ENDPOINT"] = "http://127.0.0.1:4318", [key] = value };
        Assert.Throws<InvalidOperationException>(() => EmailTelemetry.Create(name => config.GetValueOrDefault(name)));
    }
}
