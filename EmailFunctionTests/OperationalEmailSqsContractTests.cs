using System.Text.Json;
using System.Text.Json.Nodes;
using GerenciamentoMecanica.Serverless.EmailFunction.Contracts;

namespace EmailFunctionTests;

public sealed class OperationalEmailSqsContractTests
{
    private static readonly Guid Order = Guid.Parse("21212121-2121-4121-8121-212121212121");

    [TestCase("SendEmail")]
    public void ReadsV1FromTheProducerAndIgnoresAdditionalFields(string type)
    {
        var input = JsonNode.Parse(Example(type))!.AsObject();
        input["future_field"] = new JsonObject { ["flag"] = true };
        var received = OperationalEmailSqsMessage.Read(input.ToJsonString());
        Assert.That(received.Envelope.MessageId, Is.EqualTo(input["message_id"]!.GetValue<Guid>()));
        Assert.That(received.Envelope.OrderId, Is.EqualTo(Order));
        Assert.That(received.Envelope.MessageType, Is.EqualTo(type));
        Assert.That(received.Envelope.SchemaVersion, Is.EqualTo(1));
        Assert.That(received.Email.Type, Is.EqualTo("budget_available"));
        Assert.That(received.Email.ToEmail, Is.EqualTo("cliente@example.invalid"));
        Assert.That(received.Email.HtmlBody, Does.Contain("proposta"));
    }

    [Test]
    public void ReportsUnknownVersionBeforeReadingItsBusinessPayload()
    {
        var body = JsonNode.Parse(Example("SendEmail"))!.AsObject();
        body["schema_version"] = 2;
        body.Remove("email");
        var error = Assert.Throws<UnsupportedSqsSchemaVersionException>(() => OperationalEmailSqsMessage.Read(body.ToJsonString()));
        Assert.That(error!.MessageType, Is.EqualTo("SendEmail"));
        Assert.That(error.SchemaVersion, Is.EqualTo(2));
    }

    [TestCase("message_id")]
    [TestCase("order_id")]
    [TestCase("schema_version")]
    [TestCase("email")]
    public void RejectsMissingRequiredFields(string field)
    {
        var body = JsonNode.Parse(Example("SendEmail"))!.AsObject();
        body.Remove(field);
        Assert.Throws<JsonException>(() => OperationalEmailSqsMessage.Read(body.ToJsonString()));
    }

    [Test]
    public void RejectsDuplicateEnvelopeFieldsAndEmptyIds()
    {
        var original = Example("SendEmail");
        var duplicate = original.Insert(1, "\"schema_version\":2,");
        Assert.Throws<JsonException>(() => OperationalEmailSqsMessage.Read(duplicate));

        var emptyId = JsonNode.Parse(original)!.AsObject();
        emptyId["order_id"] = Guid.Empty.ToString("D");
        Assert.Throws<JsonException>(() => OperationalEmailSqsMessage.Read(emptyId.ToJsonString()));
    }

    [TestCase(false)]
    [TestCase(true)]
    public void AllowsMissingOrNullOptionalHtmlAndIgnoresAdditionalEmailFields(bool useNull)
    {
        var body = JsonNode.Parse(Example("SendEmail"))!.AsObject();
        var email = body["email"]!.AsObject();
        if (useNull)
            email["htmlBody"] = null;
        else
            email.Remove("htmlBody");
        email["delivery_hint"] = true;
        var decoded = OperationalEmailSqsMessage.Read(body.ToJsonString());
        Assert.That(decoded.Email.HtmlBody, Is.Null);
        Assert.That(decoded.Email.TextBody, Does.Contain("ordem"));
    }

    [Test]
    public void OperationalQueueRejectsAccessCodesAndHeaderControls()
    {
        var body = JsonNode.Parse(Example("SendEmail"))!.AsObject();
        var email = body["email"]!.AsObject();
        email["type"] = "customer_access_code";
        Assert.Throws<JsonException>(() => OperationalEmailSqsMessage.Read(body.ToJsonString()));
        email["type"] = "status_changed";
        email["subject"] = "Assunto\r\nCom outra linha";
        Assert.Throws<JsonException>(() => OperationalEmailSqsMessage.Read(body.ToJsonString()));
    }

    private static string Example(string type) => type switch
    {
        "SendEmail" => """{"message_id":"00000003-1111-4111-8111-111111111111","message_type":"SendEmail","schema_version":1,"order_id":"21212121-2121-4121-8121-212121212121","email":{"type":"budget_available","toName":"Cliente de teste","toEmail":"cliente@example.invalid","subject":"Orçamento disponível","textBody":"A proposta da sua ordem de serviço está disponível.","htmlBody":"<p>A proposta da sua ordem de serviço está disponível.</p>"}}""",
        _ => throw new ArgumentOutOfRangeException(nameof(type))
    };
}
