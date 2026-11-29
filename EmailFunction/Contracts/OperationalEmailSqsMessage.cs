using System.Text;
using System.Text.Json;

namespace GerenciamentoMecanica.Serverless.EmailFunction.Contracts;

public sealed record OperationalEmailSqsMessage(SqsMessageEnvelope Envelope, EmailRequest Email)
{
    public static OperationalEmailSqsMessage Read(string body)
    {
        if (Encoding.UTF8.GetByteCount(body) > EmailRequestParser.MaximumPayloadBytes)
            throw new JsonException("A mensagem SQS excede o tamanho aceito pela EmailFunction.");
        return SqsContract.Read<OperationalEmailSqsMessage>(body, version => version == 1 ? ReadV1 : null);
    }

    private static OperationalEmailSqsMessage ReadV1(SqsMessageEnvelope envelope, JsonElement payload)
    {
        if (envelope.MessageType != "SendEmail" || !payload.TryGetProperty("email", out var email) ||
            EmailRequestParser.ParseOperationalEmail(email) is not { } request)
            throw new JsonException("Pedido de e-mail operacional inválido.");
        return new(envelope, request);
    }
}
