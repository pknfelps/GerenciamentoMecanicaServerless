using GerenciamentoMecanica.Observability;
using GerenciamentoMecanica.SignalTesting;
using Amazon.Runtime;
using Amazon.Runtime.CredentialManagement;
using Amazon.SQS;
using Amazon.SQS.Model;
using GerenciamentoMecanica.Serverless.EmailFunction;
using GerenciamentoMecanica.Serverless.EmailFunction.Smtp;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using EmailEventHandler = GerenciamentoMecanica.Serverless.EmailFunction.EventHandler;

namespace EmailFunctionTests;

public sealed partial class SmtpEmailSenderTests
{
    [Test]
    public async Task OperationalQueueCapturesSmtpAndAcknowledgesOnlyAfterSuccess()
    {
        await using var queue = await LocalEmailQueue.OpenAsync();
        var body = OperationalEmailHandlerTests.Record("producer")["body"]!.GetValue<string>();
        await queue.Client.SendMessageAsync(queue.Url, body);
        var received = await queue.Receive(queue.Url);
        Assert.That(received, Is.Not.Null);
        using var input = QueueInput(received!);
        var handler = new EmailEventHandler(() => new SmtpEmailSender(EmailTestData.Settings(container.Hostname, container.GetMappedPublicPort(2525))));
        var response = (EmailBatchResponse)await handler.HandleAsync(input, EmailTestData.Context());
        Assert.That(response.Failures, Is.Empty);
        using var captured = await WaitForMessages(1);
        Assert.That(captured.RootElement.GetProperty("rowCount").GetInt32(), Is.EqualTo(1));
        await queue.Client.DeleteMessageAsync(queue.Url, received!.ReceiptHandle);
        Assert.That(await queue.Receive(queue.Url), Is.Null);
        Assert.That(await queue.Receive(queue.Dlq), Is.Null);
    }

    [Test]
    public async Task PersistentSmtpFailureLeavesFiveReceiptsUnacknowledgedAndReachesOperationalDlq()
    {
        using var signals = new SignalRecording();
        await using var queue = await LocalEmailQueue.OpenAsync();
        var body = OperationalEmailHandlerTests.Record("producer")["body"]!.GetValue<string>();
        await queue.Client.SendMessageAsync(queue.Url, body);
        // A closed loopback port exercises the real SMTP transport without an external recipient.
        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start(); var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port; listener.Stop();
        var handler = new EmailEventHandler(() => new SmtpEmailSender(EmailTestData.Settings("127.0.0.1", port)));
        for (var attempt = 1; attempt <= 5; attempt++)
        {
            var received = await queue.Receive(queue.Url); Assert.That(received, Is.Not.Null);
            Assert.That(received!.Attributes["ApproximateReceiveCount"], Is.EqualTo(attempt.ToString()));
            using var input = QueueInput(received);
            var response = (EmailBatchResponse)await handler.HandleAsync(input, EmailTestData.Context());
            Assert.That(response.Failures.Select(x => x.Identifier), Is.EqualTo(new[] { received.MessageId }));
        }
        Assert.That(await queue.Receive(queue.Url), Is.Null);
        var dead = await queue.Receive(queue.Dlq); Assert.That(dead, Is.Not.Null);
        using var original = JsonDocument.Parse(body); using var redriven = JsonDocument.Parse(dead!.Body);
        Assert.That(redriven.RootElement.GetProperty("message_id").GetGuid(), Is.EqualTo(original.RootElement.GetProperty("message_id").GetGuid()));
        await queue.Client.DeleteMessageAsync(queue.Dlq, dead.ReceiptHandle);
        Assert.That(signals.Count(OperationSignals.TechnicalFailures, "email.send"), Is.EqualTo(5));
        Assert.That(signals.Count(OperationSignals.TerminalFailures, "email.send"), Is.Zero);
        Assert.That(signals.Spans.Select(x => x.GetTagItem("attempt")), Is.EqualTo(new[] { 1, 2, 3, 4, 5 }));
        signals.Evidence("email-five-smtp-failures-dlq");
        using var mailbox = await WaitForMessages(0);
        Assert.That(mailbox.RootElement.GetProperty("rowCount").GetInt32(), Is.Zero);
    }


    [Test]
    public async Task OperationalQueuePreservesW3cThroughRealSqsAndSmtp()
    {
        var spans = new List<System.Diagnostics.Activity>();
        using var listener = new System.Diagnostics.ActivityListener
        {
            ShouldListenTo = source => source.Name == InboxTelemetry.SourceName,
            Sample = (ref System.Diagnostics.ActivityCreationOptions<System.Diagnostics.ActivityContext> _) =>
                System.Diagnostics.ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = spans.Add
        };
        System.Diagnostics.ActivitySource.AddActivityListener(listener);
        await using var queue = await LocalEmailQueue.OpenAsync();
        var body = OperationalEmailHandlerTests.Record("producer")["body"]!.GetValue<string>();
        System.Diagnostics.ActivityContext published;
        using (var producer = new System.Diagnostics.Activity("local publish").Start())
        {
            published = producer.Context;
            await queue.Client.SendMessageAsync(new SendMessageRequest
            {
                QueueUrl = queue.Url, MessageBody = body,
                MessageAttributes = new() { ["traceparent"] = new() { DataType = "String", StringValue = producer.Id } }
            });
        }
        var received = await queue.Receive(queue.Url);
        Assert.That(received, Is.Not.Null);
        Assert.That(received!.MessageAttributes["traceparent"].StringValue, Does.Contain(published.TraceId.ToString()));
        using var invocation = new System.Diagnostics.Activity("local lambda").Start();
        using var input = QueueInput(received);
        var handler = new EmailEventHandler(() => new SmtpEmailSender(EmailTestData.Settings(container.Hostname, container.GetMappedPublicPort(2525))));
        var response = (EmailBatchResponse)await handler.HandleAsync(input, EmailTestData.Context());
        Assert.That(response.Failures, Is.Empty);
        var span = spans.Single();
        Assert.That(span.TraceId, Is.EqualTo(invocation.TraceId));
        Assert.That(span.ParentSpanId, Is.EqualTo(invocation.SpanId));
        Assert.That(span.Links.Single().Context.TraceId, Is.EqualTo(published.TraceId));
        Assert.That(span.Links.Single().Context.SpanId, Is.EqualTo(published.SpanId));
        Assert.That(span.GetTagItem("messaging.message.id"), Is.EqualTo(received.MessageId));
        await queue.Client.DeleteMessageAsync(queue.Url, received.ReceiptHandle);
        Assert.That(await queue.Receive(queue.Url), Is.Null);
        using var captured = await WaitForMessages(1);
        Assert.That(captured.RootElement.GetProperty("rowCount").GetInt32(), Is.EqualTo(1));
    }

    private static MemoryStream QueueInput(Message message) => OperationalEmailHandlerTests.Batch(new JsonObject
    {
        ["messageId"] = message.MessageId,
        ["eventSource"] = "aws:sqs",
        ["body"] = message.Body,
        ["messageAttributes"] = new JsonObject((message.MessageAttributes ?? []).ToDictionary(
            item => item.Key, item => (JsonNode?)new JsonObject { ["dataType"] = item.Value.DataType, ["stringValue"] = item.Value.StringValue })),
        ["attributes"] = new JsonObject(message.Attributes.ToDictionary(x => x.Key, x => (JsonNode?)JsonValue.Create(x.Value)))
    });

    private sealed class LocalEmailQueue(AmazonSQSClient client, X509Certificate2 root, string url, string dlq, string visibility) : IAsyncDisposable
    {
        public AmazonSQSClient Client => client;
        public string Url => url;
        public string Dlq => dlq;
        public static async Task<LocalEmailQueue> OpenAsync()
        {
            var path = Environment.GetEnvironmentVariable("SAGA_SQS_TEST_MANIFEST");
            if (string.IsNullOrWhiteSpace(path)) Assert.Ignore("Defina SAGA_SQS_TEST_MANIFEST com o perfil local iniciado com --include-email.");
            using var document = JsonDocument.Parse(await File.ReadAllTextAsync(path!)); var data = document.RootElement;
            var endpoint = new Uri(data.GetProperty("endpoint").GetString()!);
            Assert.That(endpoint.AbsoluteUri.TrimEnd('/'), Is.EqualTo("https://127.0.0.1:9297"));
            var credentials = new CredentialProfileStoreChain(data.GetProperty("credentials_file").GetString());
            Assert.That(credentials.TryGetAWSCredentials("default", out var aws), Is.True);
            var info = data.GetProperty("queues").GetProperty("email");
            var url = info.GetProperty("queue_url").GetString()!; var dlq = info.GetProperty("dlq_url").GetString()!;
            foreach (var target in new[] { url, dlq })
            {
                var parsed = new Uri(target); Assert.That(parsed.GetLeftPart(UriPartial.Authority), Is.EqualTo("https://127.0.0.1:9297"));
                Assert.That(parsed.AbsolutePath, Does.StartWith("/000000000000/mecanica-local-email-operacional-inbox"));
            }
            var ca = X509CertificateLoader.LoadCertificateFromFile(data.GetProperty("ca_bundle").GetString()!);
            var client = new AmazonSQSClient(aws, new AmazonSQSConfig { ServiceURL = endpoint.AbsoluteUri, AuthenticationRegion = "us-east-1", MaxErrorRetry = 0, HttpClientFactory = new LocalEmailCertificate(ca) });
            var attributes = await client.GetQueueAttributesAsync(url, new List<string> { "VisibilityTimeout" });
            await client.SetQueueAttributesAsync(url, new Dictionary<string, string> { { "VisibilityTimeout", "0" } });
            return new(client, ca, url, dlq, attributes.Attributes["VisibilityTimeout"]);
        }
        public async Task<Message?> Receive(string target) => (await client.ReceiveMessageAsync(new ReceiveMessageRequest
        {
            QueueUrl = target,
            WaitTimeSeconds = 1,
            VisibilityTimeout = 0,
            MaxNumberOfMessages = 1,
            MessageSystemAttributeNames = ["ApproximateReceiveCount"],
            MessageAttributeNames = ["traceparent"]
        })).Messages?.SingleOrDefault();
        public async ValueTask DisposeAsync()
        {
            try { await client.SetQueueAttributesAsync(url, new Dictionary<string, string> { { "VisibilityTimeout", visibility } }); }
            finally { client.Dispose(); root.Dispose(); }
        }
    }

    private sealed class LocalEmailCertificate(X509Certificate2 root) : HttpClientFactory
    {
        public override HttpClient CreateHttpClient(IClientConfig config) => new(new HttpClientHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (request, certificate, _, errors) =>
            {
                if (request.RequestUri is not { Scheme: "https", Host: "127.0.0.1" } || certificate is null || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None) return false;
                using var chain = new X509Chain(); chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(root); chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                return chain.Build(certificate);
            }
        });
    }
}
