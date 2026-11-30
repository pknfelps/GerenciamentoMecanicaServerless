using Amazon.Lambda.APIGatewayEvents;
using Amazon.Lambda.Serialization.SystemTextJson;
using GerenciamentoMecanica.Autenticacao.Function.Http;
using System.Security.Claims;
using System.Text;

namespace GerenciamentoMecanica.Autenticacao.FunctionTests;

public sealed class InternalUsersGatewayIdentityTests
{
    private const string Subject = "f1269c6e-72d1-4d62-a869-9d20586d68da";

    [TestCase("Admin")]
    [TestCase("Mechanic")]
    public void MapsTheAuthorizerEnvelopeInsteadOfTheCallerHeaders(string role)
    {
        var request = Deserialize($$"""
            {"httpMethod":"PATCH","path":"/Users",
             "headers":{"X-Mecanica-User-Role":"Customer","X-Mecanica-User-Id":"1ebe6afe-f4f3-452a-98ce-45575cd9bc2b"},
             "requestContext":{"authorizer":{"principalId":"{{Subject}}","userId":"{{Subject}}","role":"{{role}}"} } }
            """);

        var principal = InternalUsersEndpoint.ReadGatewayIdentity(request.RequestContext.Authorizer);

        Assert.That(principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value, Is.EqualTo(Subject));
        Assert.That(principal?.IsInRole(role), Is.True);
    }

    [TestCase("f1269c6e-72d1-4d62-a869-9d20586d68da", "admin")]
    [TestCase("f1269c6e-72d1-4d62-a869-9d20586d68da", null)]
    [TestCase("aa28d0fd-cd06-4b87-9d54-b43288b623d4", "Admin")]
    public async Task InvalidGatewayEnvelopeIsRejectedBeforeTheUsersRuntime(string principalId, string? role)
    {
        var request = Deserialize($$"""
            {"httpMethod":"GET","path":"/Users","headers":{"Authorization":"Bearer legacy-token"},
             "requestContext":{"authorizer":{"principalId":"{{principalId}}","userId":"{{Subject}}","role":"{{role}}"} } }
            """);
        var response = await InternalUsersEndpoint.ExecuteAsync(request, "test-trace", null, CancellationToken.None);
        Assert.That(response.StatusCode, Is.EqualTo(401));
    }

    [Test]
    public async Task CallerHeadersAloneDoNotAuthenticate()
    {
        var request = Deserialize($$"""
            {"httpMethod":"GET","path":"/Users",
             "headers":{"X-Mecanica-User-Role":"Admin","X-Mecanica-User-Id":"{{Subject}}"} }
            """);
        var response = await InternalUsersEndpoint.ExecuteAsync(request, "test-trace", null, CancellationToken.None);
        Assert.That(response.StatusCode, Is.EqualTo(401));
    }

    private static APIGatewayProxyRequest Deserialize(string json)
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        return new DefaultLambdaJsonSerializer().Deserialize<APIGatewayProxyRequest>(stream);
    }
}
