using Amazon.Lambda.Core;
using GerenciamentoMecanica.Serverless.EmailFunction;
using GerenciamentoMecanica.Serverless.EmailFunction.Contracts;
using GerenciamentoMecanica.Serverless.EmailFunction.Smtp;
using NSubstitute;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using EmailEventHandler = GerenciamentoMecanica.Serverless.EmailFunction.EventHandler;

namespace EmailFunctionTests;

public sealed class OperationalEmailHandlerTests
{
    private static readonly Guid Order = Guid.Parse("21212121-2121-4121-8121-212121212121");

    internal static JsonObject Record(string receipt, string subject = "Orçamento disponível", int version = 1) => new()
    {
        ["messageId"] = receipt,
        ["eventSource"] = "aws:sqs",
        ["body"] = JsonSerializer.Serialize(new
        {
            message_id = Guid.NewGuid(),
            message_type = "SendEmail",
            schema_version = version,
            order_id = Order,
            email = new
            {
                type = "budget_available",
                toName = "Cliente",
                toEmail = "cliente@example.invalid",
                subject,
                textBody = "Consulte sua proposta no sistema."
            }
        })
    };

    internal static MemoryStream Batch(params JsonObject[] records) =>
        new(Encoding.UTF8.GetBytes(new JsonObject { ["Records"] = new JsonArray(records.Cast<JsonNode>().ToArray()) }.ToJsonString()));

    [Test]
    public async Task PrivateInvokeStillReturnsTheVersionOneEmailResponse()
    {
        var sender = Substitute.For<ISmtpEmailSender>();
        using var input = EmailTestData.Payload();
        var result = await new EmailEventHandler(() => sender).HandleAsync(input, EmailTestData.Context());
        Assert.That(result, Is.TypeOf<EmailResponse>());
        Assert.That(((EmailResponse)result).Outcome, Is.EqualTo("captured"));
        await sender.Received(1).SendAsync(Arg.Is<EmailRequest>(r => r.Type == "customer_access_code"), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task BatchConfirmsSuccessAndRetriesOnlyFailedOrUnsupportedMessagesWithoutLeakingContent()
    {
        var sender = Substitute.For<ISmtpEmailSender>();
        sender.SendAsync(Arg.Any<EmailRequest>(), Arg.Any<CancellationToken>()).Returns(call =>
            call.Arg<EmailRequest>().Subject == "Falha privada" ? Task.FromException(new IOException("segredo SMTP cliente@example.invalid")) : Task.CompletedTask);
        var logger = Substitute.For<ILambdaLogger>();
        using var input = Batch(Record("ok"), Record("failed", "Falha privada"), Record("unknown", version: 2));
        var result = (EmailBatchResponse)await new EmailEventHandler(() => sender).HandleAsync(input, EmailTestData.Context(logger));
        Assert.That(result.Failures.Select(x => x.Identifier), Is.EqualTo(new[] { "failed", "unknown" }));
        await sender.Received(2).SendAsync(Arg.Any<EmailRequest>(), Arg.Any<CancellationToken>());
        var logs = string.Join("\n", logger.ReceivedCalls().SelectMany(x => x.GetArguments()).OfType<string>());
        Assert.That(logs, Does.Contain("SendEmail").And.Contain("schema_version"));
        Assert.That(logs, Does.Not.Contain("cliente@example.invalid").And.Not.Contain("Consulte sua proposta").And.Not.Contain("segredo SMTP").And.Not.Contain("Falha privada"));
        using var json = JsonDocument.Parse(JsonSerializer.Serialize(result));
        Assert.That(json.RootElement.GetProperty("batchItemFailures")[0].GetProperty("itemIdentifier").GetString(), Is.EqualTo("failed"));
    }

    [Test]
    public async Task MalformedBodyAndExpiredBudgetRemainEligibleForRedrive()
    {
        var sender = Substitute.For<ISmtpEmailSender>();
        sender.SendAsync(Arg.Any<EmailRequest>(), Arg.Any<CancellationToken>()).Returns(call => Task.Delay(Timeout.Infinite, call.Arg<CancellationToken>()));
        var malformed = Record("invalid"); malformed["body"] = "{";
        using var input = Batch(malformed, Record("slow"), Record("not-started"));
        var result = (EmailBatchResponse)await new EmailEventHandler(() => sender).HandleAsync(input,
            EmailTestData.Context(remaining: TimeSpan.FromMilliseconds(1100)));
        Assert.That(result.Failures.Select(x => x.Identifier), Is.EqualTo(new[] { "invalid", "slow", "not-started" }));
        await sender.Received(1).SendAsync(Arg.Any<EmailRequest>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public void UnidentifiableBatchFailsTheInvocationInsteadOfAcknowledgingMessages()
    {
        var record = Record("invalid"); record.Remove("messageId");
        using var input = Batch(record);
        var sender = Substitute.For<ISmtpEmailSender>();
        Assert.ThrowsAsync<JsonException>(async () => await new EmailEventHandler(() => sender).HandleAsync(input, EmailTestData.Context()));
        sender.DidNotReceive().SendAsync(Arg.Any<EmailRequest>(), Arg.Any<CancellationToken>());
    }
}
