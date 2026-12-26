using GerenciamentoMecanica.Serverless.EmailFunction;
using GerenciamentoMecanica.Observability;
using EmailEventHandler = GerenciamentoMecanica.Serverless.EmailFunction.EventHandler;
using GerenciamentoMecanica.Serverless.EmailFunction.Contracts;
using GerenciamentoMecanica.Serverless.EmailFunction.Smtp;
using NSubstitute;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace EmailFunctionTests;

[TestFixture, NonParallelizable]
public sealed class OperationalEmailTraceTests
{
    private const string Parent = "00-11111111111111111111111111111111-2222222222222222-01";

    [Test]
    public async Task EachMessageKeepsTheInvocationParentAndItsOwnLinkAndPartialResponse()
    {
        var spans = new List<Activity>();
        using var listener = Listen(spans);
        using var invocation = new Activity("lambda").Start();
        var sender = Substitute.For<ISmtpEmailSender>();
        sender.SendAsync(Arg.Any<EmailRequest>(), Arg.Any<CancellationToken>()).Returns(call =>
            call.Arg<EmailRequest>().Subject == "retry" ? Task.FromException(new IOException("private SMTP response")) : Task.CompletedTask);
        var first = Record(Parent);
        var second = Record(Parent.Replace(new string('1', 32), new string('3', 32)), "retry");
        using var input = OperationalEmailHandlerTests.Batch(first, second);
        var result = (EmailBatchResponse)await new EmailEventHandler(() => sender).HandleAsync(input, EmailTestData.Context());
        Assert.That(result.Failures.Select(x => x.Identifier), Is.EqualTo(new[] { second["messageId"]!.GetValue<string>() }));
        Assert.That(spans, Has.Count.EqualTo(2));
        for (var index = 0; index < 2; index++)
        {
            var record = index == 0 ? first : second;
            using var body = JsonDocument.Parse(record["body"]!.GetValue<string>());
            Assert.That(spans[index].TraceId, Is.EqualTo(invocation.TraceId));
            Assert.That(spans[index].ParentSpanId, Is.EqualTo(invocation.SpanId));
            Assert.That(spans[index].Links.Single().Context.TraceId.ToHexString(), Is.EqualTo(new string(index == 0 ? '1' : '3', 32)));
            Assert.That(spans[index].GetTagItem("message_id"), Is.EqualTo(body.RootElement.GetProperty("message_id").GetString()));
            Assert.That(spans[index].GetTagItem("messaging.message.id"), Is.EqualTo(record["messageId"]!.GetValue<string>()));
        }
        Assert.That(spans[0].SpanId, Is.Not.EqualTo(spans[1].SpanId));
        Assert.That(spans[0].Status, Is.EqualTo(ActivityStatusCode.Ok));
        Assert.That(spans[1].Status, Is.EqualTo(ActivityStatusCode.Error));
        Assert.That(Activity.Current, Is.SameAs(invocation));
        TestContext.Out.WriteLine(JsonSerializer.Serialize(spans.Select(span => new {
            trace_id = span.TraceId.ToString(), span_id = span.SpanId.ToString(), parent_span_id = span.ParentSpanId.ToString(),
            links = span.Links.Select(link => new { trace_id = link.Context.TraceId.ToString(), span_id = link.Context.SpanId.ToString() }),
            tags = span.TagObjects.ToDictionary(item => item.Key, item => item.Value)
        })));
    }

    [Test]
    public async Task MissingAndMalformedContextsStillDeliverEachEmailWithANewTrace()
    {
        var spans = new List<Activity>();
        using var listener = Listen(spans);
        using var invocation = new Activity("lambda").Start();
        var sender = Substitute.For<ISmtpEmailSender>();
        var missing = Record(null);
        var invalid = Record("invalid");
        using var input = OperationalEmailHandlerTests.Batch(missing, invalid);
        var result = (EmailBatchResponse)await new EmailEventHandler(() => sender).HandleAsync(input, EmailTestData.Context());
        Assert.That(result.Failures, Is.Empty);
        await sender.Received(2).SendAsync(Arg.Any<EmailRequest>(), Arg.Any<CancellationToken>());
        Assert.That(spans, Has.Count.EqualTo(2));
        Assert.That(spans.Select(span => span.TraceId), Is.Unique);
        foreach (var span in spans)
        {
            Assert.That(span.TraceId, Is.Not.EqualTo(invocation.TraceId));
            Assert.That(span.ParentSpanId, Is.EqualTo(default(ActivitySpanId)));
            Assert.That(span.Links.Single().Context.TraceId, Is.EqualTo(invocation.TraceId));
        }
    }

    private static JsonObject Record(string? parent, string subject = "captured")
    {
        var record = OperationalEmailHandlerTests.Record(Guid.NewGuid().ToString(), subject);
        if (parent is not null) record["messageAttributes"] = new JsonObject
        {
            ["traceparent"] = new JsonObject { ["dataType"] = "String", ["stringValue"] = parent },
            ["baggage"] = new JsonObject { ["dataType"] = "String", ["stringValue"] = "private@example.invalid" }
        };
        return record;
    }

    private static ActivityListener Listen(List<Activity> spans)
    {
        var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == InboxTelemetry.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = spans.Add
        };
        ActivitySource.AddActivityListener(listener);
        return listener;
    }
}
