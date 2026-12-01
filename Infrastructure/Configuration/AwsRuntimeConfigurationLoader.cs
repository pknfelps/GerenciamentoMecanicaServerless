using GerenciamentoMecanica.Autenticacao.Infrastructure.Observability;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using Amazon.SimpleSystemsManagement;
using Amazon.SimpleSystemsManagement.Model;
using Npgsql;
using System.Globalization;
using System.Text.Json;

namespace GerenciamentoMecanica.Autenticacao.Infrastructure.Configuration;

public sealed class AwsRuntimeConfigurationLoader(
    IAmazonSimpleSystemsManagement parameters,
    IAmazonSecretsManager secrets, IntegrationMetrics? metrics = null)
{
    public static TimeSpan InitializationTimeout => TimeSpan.FromSeconds(8);

    public async Task<RuntimeConfiguration> LoadAsync(
        RuntimeEnvironment environment,
        string certificatePath,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(environment);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(InitializationTimeout);

        var stage = "read runtime parameters";

        try
        {
            deadline.Token.ThrowIfCancellationRequested();

            var basePrefix = $"/mecanica/{environment.Name}/base/v2/";
            var databasePrefix = $"/mecanica/{environment.Name}/database/v2/";

            string[] names =
            [
                basePrefix + "jwt-secret-arn", basePrefix + "jwt-issuer", basePrefix + "jwt-audience",
                databasePrefix + "endpoint", databasePrefix + "port", databasePrefix + "auth-database-name",
                databasePrefix + "auth-secret-arn", databasePrefix + "auth-db-user", databasePrefix + "ssl-mode"
            ];

            var values = await LoadParametersAsync(names, deadline.Token, cancellationToken);
            var emailPrefix = $"/mecanica/{environment.Name}/email/v1/";
            string[] emailNames = [emailPrefix + "invocation-arn", emailPrefix + "contract-version"];
            var emailValues = await LoadParametersAsync(emailNames, deadline.Token, cancellationToken);
            var email = EmailInvocationConfiguration.Parse(environment,
                emailValues[emailNames[0]], emailValues[emailNames[1]]);
            var jwtArn = values[basePrefix + "jwt-secret-arn"];
            var databaseArn = values[databasePrefix + "auth-secret-arn"];

            ValidateSecretArn(jwtArn, environment, "base/jwt");
            ValidateSecretArn(databaseArn, environment, "database/auth");

            var databaseName = values[databasePrefix + "auth-database-name"];
            if (databaseName != "mecanica_identity")
                throw new ConfigurationValidationException("Database auth name must be mecanica_identity.");

            if (values[databasePrefix + "auth-db-user"] != "mecanica_auth")
                throw new ConfigurationValidationException("Database auth user must be mecanica_auth.");

            if (values[databasePrefix + "ssl-mode"] != "verify-full")
                throw new ConfigurationValidationException("Database SSL mode must be verify-full.");

            if (!File.Exists(certificatePath))
                throw new ConfigurationValidationException("Published RDS root certificate is missing.");

            if (!int.TryParse(values[databasePrefix + "port"], NumberStyles.None, CultureInfo.InvariantCulture,
                    out var port) || port is < 1 or > 65535)
                throw new ConfigurationValidationException("Database port is invalid.");

            stage = "read JWT secret";

            var jwt = await ReadJwtAsync(jwtArn, values[basePrefix + "jwt-issuer"], values[basePrefix + "jwt-audience"],
                deadline.Token, cancellationToken);

            stage = "read database auth secret";

            using var databaseDocument = await ReadSecretAsync(databaseArn, deadline.Token, cancellationToken);

            var username = ReadField(databaseDocument.RootElement, "username");
            var password = ReadField(databaseDocument.RootElement, "password");

            if (username != values[databasePrefix + "auth-db-user"])
                throw new ConfigurationValidationException("Database secret username must match mecanica_auth.");

            stage = "prepare the PostgreSQL configuration";

            var connection = new NpgsqlConnectionStringBuilder
            {
                Host = values[databasePrefix + "endpoint"],
                Port = port,
                Database = databaseName,
                Username = username,
                Password = password,
                SslMode = SslMode.VerifyFull,
                RootCertificate = certificatePath,
                GssEncryptionMode = GssEncryptionMode.Disable,
                Pooling = false,
                Timeout = 5,
                CommandTimeout = 5
            };

            deadline.Token.ThrowIfCancellationRequested();

            return new RuntimeConfiguration(jwt, new PostgreSqlConfiguration(connection), email);
        }
        catch (ConfigurationValidationException exception)
        {
            throw new InvalidOperationException(exception.Message);
        }
        catch (OperationCanceledException)
        {
            throw new InvalidOperationException(
                "AWS runtime configuration was canceled or exceeded the 8-second deadline.");
        }
        catch (Exception)
        {
            // SDK/JSON exceptions can contain response bodies. Never retain them in startup errors.
            throw new InvalidOperationException($"Unable to {stage}. Check runtime configuration and access.");
        }
    }

    public async Task<JwtConfiguration> LoadJwtAsync(RuntimeEnvironment environment, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(environment);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(InitializationTimeout);

        try
        {
            var prefix = $"/mecanica/{environment.Name}/base/v2/";
            string[] names = [prefix + "jwt-secret-arn", prefix + "jwt-issuer", prefix + "jwt-audience"];
            var values = await LoadParametersAsync(names, deadline.Token, cancellationToken);
            var arn = values[names[0]];
            ValidateSecretArn(arn, environment, "base/jwt");
            return await ReadJwtAsync(arn, values[names[1]], values[names[2]], deadline.Token, cancellationToken);
        }
        catch (ConfigurationValidationException exception)
        {
            throw new InvalidOperationException(exception.Message);
        }
        catch (OperationCanceledException)
        {
            throw new InvalidOperationException("JWT configuration was canceled or exceeded the 8-second deadline.");
        }
        catch (Exception)
        {
            // AWS and JSON exceptions can include unfiltered response content.
            throw new InvalidOperationException("Unable to load JWT configuration. Check runtime configuration and access.");
        }
    }

    private async Task<JwtConfiguration> ReadJwtAsync(string arn, string issuer, string audience,
        CancellationToken cancellationToken, CancellationToken callerCancellation)
    {
        using var document = await ReadSecretAsync(arn, cancellationToken, callerCancellation);
        var key = ReadField(document.RootElement, "key");
        if (key.Length < 32)
            throw new ConfigurationValidationException("JWT signing key must contain at least 32 characters.");

        return new JwtConfiguration(key, issuer, audience);
    }

    private async Task<Dictionary<string, string>> LoadParametersAsync(string[] names,
        CancellationToken cancellationToken, CancellationToken callerCancellation)
    {
        var response = await IntegrationMetrics.MeasureAsync(metrics, "ssm", "get_parameters", "bootstrap",
            () => parameters.GetParametersAsync(new GetParametersRequest
            {
                Names = [.. names],
                WithDecryption = false
            }, cancellationToken).WaitAsync(cancellationToken), callerCancellation);
        return ReadParameters(response, names);
    }

    private async Task<JsonDocument> ReadSecretAsync(string arn, CancellationToken cancellationToken, CancellationToken callerCancellation)
    {
        var response = await IntegrationMetrics.MeasureAsync(metrics, "secretsmanager", "get_secret_value", "bootstrap",
            () => secrets.GetSecretValueAsync(new GetSecretValueRequest
        {
            SecretId = arn,
            VersionStage = "AWSCURRENT"
        }, cancellationToken).WaitAsync(cancellationToken), callerCancellation);

        if (string.IsNullOrWhiteSpace(response.SecretString))
            throw new ConfigurationValidationException("Secret must contain a JSON object.");

        return JsonDocument.Parse(response.SecretString);
    }

    private static string ReadField(JsonElement document, string field)
    {
        if (document.ValueKind != JsonValueKind.Object || !document.TryGetProperty(field, out var value)
                                                       || value.ValueKind != JsonValueKind.String ||
                                                       string.IsNullOrWhiteSpace(value.GetString()))
            throw new ConfigurationValidationException($"Secret field '{field}' is missing or invalid.");

        return value.GetString()!;
    }

    private static Dictionary<string, string> ReadParameters(GetParametersResponse response, string[] names)
    {
        if (response.InvalidParameters is { Count: > 0 })
            throw new ConfigurationValidationException("AWS reported invalid runtime parameters.");

        var values = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (var name in names)
        {
            var matches = response.Parameters?.Where(parameter => parameter.Name == name).ToArray();

            if (matches is not { Length: 1 } || matches[0].Type != ParameterType.String
                                             || string.IsNullOrWhiteSpace(matches[0].Value))
                throw new ConfigurationValidationException($"Required String parameter is missing or invalid: {name}.");

            values.Add(name, matches[0].Value);
        }

        return values;
    }

    private static void ValidateSecretArn(string arn, RuntimeEnvironment environment, string name)
    {
        var prefix =
            $"arn:aws:secretsmanager:{environment.Region}:{RuntimeEnvironment.AccountId}:secret:/mecanica/{environment.Name}/{name}-";

        if (!arn.StartsWith(prefix, StringComparison.Ordinal))
            throw new ConfigurationValidationException(
                "Secret ARN must match the expected account, region, environment and resource.");

        var suffix = arn.AsSpan(prefix.Length);

        if (suffix.Length != 6 || !suffix.ToArray().All(char.IsAsciiLetterOrDigit))
            throw new ConfigurationValidationException("Secret ARN has an invalid resource suffix.");
    }

}
