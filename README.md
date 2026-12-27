# Funções serverless da oficina

AuthFunction .NET 10 autentica Admin e Mechanic por senha, administra suas contas e autentica clientes por documento e código de uso único. A função mantém os dados de identidade em mecanica_identity. Atendimento sincroniza o cadastro de acesso do cliente por Invoke privado; a integração da API legada também permanece declarada. EmailFunction concentra SMTP/MIME e captura no SMTP4dev, sem relay externo.

## Estrutura e arquitetura

```mermaid
flowchart LR
    GW["REST API Gateway — Infraestrutura"] -->|Versão numérica| AUTH["AuthFunction — stack auth"]
    GW -->|"Bearer / alias live"| AZ["Authorizer — stack auth, role própria"]
    A["Atendimento"] -->|"Sincronização / Invoke IAM live"| AUTH
    AUTH -->|"Login por código / Invoke IAM live"| EMAIL["EmailFunction — stack email"]
    OS["OS / outbox"] -->|SendEmail| Q["SQS operacional + DLQ — stack email"]
    Q -->|Event source mapping| EMAIL
    AUTH -->|"TLS 5432 / mecanica_auth"| DB[("mecanica_identity — RDS de BancoDados")]
    EMAIL -->|"NLB 2525 / NodePort 30025"| SMTP["SMTP4dev — base Infraestrutura"]
    AUTH --> EXT["Extensão Collector"]
    EXT -->|OTLP HTTPS| NR["New Relic — configuração persistente"]
    EMAIL --> LOG["CloudWatch Logs"]
    BOOT["Bootstrap: roles Lambda e metadados de credenciais"] -.-> AUTH
    BOOT -.-> AZ
    BOOT -.-> EMAIL
```

[Topologia e propriedade dos recursos da Fase 4](https://github.com/pknfelps/GerenciamentoMecanicaInfraestrutura/blob/c46a44eff6b198a08edb62f0ee91141c5872dcda/docs/arquitetura/topologia.md).

Este repositório opera duas stacks SAM. A stack Auth contém AuthFunction e Lambda Authorizer, com roles distintas; a stack Email contém a função, entrada SQS, DLQ e vínculo de consumo operacional. Infraestrutura mantém as roles runtime persistentes no bootstrap, os SGs reservados e a base/NLB/SMTP; SAM mantém os egress das funções. Auth e Email têm conectividade VPC; o Authorizer não possui `VpcConfig`.

Identidade pertence funcionalmente a Serverless, mas o SQL `InitIdentity.sql` ainda está em BancoDados e é aplicado pelo Job administrativo desse proprietário. Não há SQL de schema versionado aqui na revisão documentada. Email recebe códigos por Invoke privado de Auth e e-mails operacionais de OS por SQS; são caminhos distintos. O Compositor não executa dentro destas funções.

| Projeto | Responsabilidade |
|---|---|
| Domain | Identidade, status e elegibilidade; sem AWS/banco |
| Application | Caso de uso e interfaces de consulta/emissão |
| Infrastructure | Configuração AWS, PostgreSQL, documentos/JWT e métricas de acessos |
| AuthFunction | Handlers REST proxy e Authorizer, bootstrap/runtime reutilizável e composição OTel da autenticação |
| EmailFunction | Contratos Invoke/SQS e transporte SMTP centralizado; sem banco/JWT |
| EmailFunctionTests | Contrato, configuração, handler e captura SMTP4dev descartável |
| ApplicationTests/ContractTests/InfrastructureTests/AuthFunctionTests | Regras, pacote, configuração/adaptadores/PostgreSQL e contrato do handler |

Projetos net10.0, Npgsql 10.0.2/Dapper e pacote Auth.Contracts [1.0.0]. SAM CLI 1.167.0/CloudFormation entrega ZIP linux-x64/framework-dependent, runtime dotnet10/x86_64; auth usa 512 MB/15 s e email 512 MB/6 s. Não há Dockerfile da função nem novo executável local; [Compose](compose.observability.yaml) inicia somente Collector para conferência manual.

## Contrato HTTP/JWT

[contracts/openapi.json](contracts/openapi.json), versão 2.0.0, substitui POST /customers/validate por:

| Rota | Entrada | Sucesso |
|---|---|---|
| POST /customers/auth/request-code | document | 202 com challengeId opaco e mensagem genérica, sem código |
| POST /customers/auth/verify-code | challengeId, code, document | 200 com string JSON JWT Customer |

JSON UTF-8 estrito de até 4 KiB, inclusive base64, sem extras/duplicações/null. Propriedades comparadas sem distinção de maiúsculas. Documento normalizado pelo pacote antes do bootstrap; código com oito dígitos ASCII e UUID não vazio. Entradas inválidas não inicializam AWS ou SQL. Authorization não evita a verificação. Erros fixos 400/401/429/500 em problem+json; Retry-After no limite; no-store em todas as respostas.

Cliente ausente/Inactive/sem e-mail utilizável recebe 202 sem escrita/limpeza/envio. Cliente elegível persiste Pending antes do Invoke e só vira Ready após captura confirmada. Falha invalida quando possível sem mascarar a original; Pending nunca autentica. Cooldown de 60 s, cinco pedidos/hora, validade de cinco minutos e cinco tentativas; consumo atômico, sem transação aberta durante envio.

JWT HS256 mantém UUID/nome cadastrado, role Customer e dez minutos, sem documento, e-mail, código, challengeId ou OS. Assinatura/consumo só retornam token após commit; sem refresh/replay/garantia de entrega única. A API aplica titularidade, cadastro Active e regras da OS, com ClockSkew zero e decisão explícita.

O OpenAPI auth 2.1.0 descreve POST /Authentication, GET/POST/PATCH/DELETE /Users e as duas operações de código de cliente. /Authentication recebe name, password e role para Admin ou Mechanic. Com Accept application/json retorna o JWT como string JSON. A resposta padrão de sucesso mantém texto simples. As operações de /Users exigem Bearer e aplicam o perfil e a titularidade da conta. O Gateway encaminha as sete operações à versão numérica publicada. [Permissões e respostas HTTP](https://github.com/pknfelps/GerenciamentoMecanicaSistema/blob/develop/docs/arquitetura/ACESSO_E_AUTENTICACAO.md).

## Consumo do Auth.Contracts

Infrastructure/ContractTests usam versão exata [1.0.0], sem checkout da API. NuGet.Config reserva o ID ao feed artifacts/auth-contracts. Na raiz, com AWS CLI autenticada e leitura autorizada do pacote:

```powershell
New-Item -ItemType Directory -Force artifacts/auth-contracts
aws s3api get-object --bucket mecanica-artifacts-121754142617-us-east-1 --expected-bucket-owner 121754142617 --key packages/GerenciamentoMecanica.Auth.Contracts/1.0.0/GerenciamentoMecanica.Auth.Contracts.1.0.0.nupkg artifacts/auth-contracts/GerenciamentoMecanica.Auth.Contracts.1.0.0.nupkg
aws s3api get-object --bucket mecanica-artifacts-121754142617-us-east-1 --expected-bucket-owner 121754142617 --key packages/GerenciamentoMecanica.Auth.Contracts/1.0.0/GerenciamentoMecanica.Auth.Contracts.1.0.0.nupkg.sha256 artifacts/auth-contracts/GerenciamentoMecanica.Auth.Contracts.1.0.0.nupkg.sha256
Get-FileHash artifacts/auth-contracts/GerenciamentoMecanica.Auth.Contracts.1.0.0.nupkg -Algorithm SHA256
Get-Content artifacts/auth-contracts/GerenciamentoMecanica.Auth.Contracts.1.0.0.nupkg.sha256
$env:NUGET_PACKAGES = Join-Path (Get-Location) artifacts/nuget/b9080cea9d303722ac072e89421505d728126cdb52d57549da4328b1e18ab4e9
```

Conferir os dois hashes contra b9080cea9d303722ac072e89421505d728126cdb52d57549da4328b1e18ab4e9 **antes do restore**. CI faz a comparação automaticamente e separa cache pelo hash. Não há scripts consumidores Get-AuthContracts/Test-AuthContracts no fluxo atual. [Produção/versionamento](https://github.com/pknfelps/GerenciamentoMecanicaSistema/blob/develop/docs/arquitetura/PACOTE_AUTH_CONTRACTS.md).

## Build, testes e publish locais

SDK 10.0.402 fixado em [global.json](global.json), sem roll-forward. Docker Linux deve estar ativo para PostgreSQL/Testcontainers; não iniciar automaticamente nem ignorar testes indisponíveis. Os testes usam bootstrap/AWS simulados e PostgreSQL descartável, sem RDS/AWS reais.

```powershell
dotnet restore GerenciamentoMecanicaServerless.slnx
dotnet build GerenciamentoMecanicaServerless.slnx -c Release --no-restore
dotnet test GerenciamentoMecanicaServerless.slnx -c Release --no-build --no-restore
dotnet restore AuthFunction/AuthFunction.csproj -r linux-x64
dotnet publish AuthFunction/AuthFunction.csproj -c Release -r linux-x64 --self-contained false --no-restore -o artifacts/publish/function-linux-x64
sam validate --lint --template-file templates/auth.yaml --region us-east-1
sam build --template-file templates/auth.yaml
```

Publish local gera os artefatos para conferência de DLL/deps/runtimeconfig, Certificates/rds-ca.pem e Observability/observability.json/collector.yaml. Os testes do handler exercitam login interno, gestão de contas, autenticação por código e sincronização privada com bootstrap injetado. Os testes de observabilidade cobrem configuração, propagação e telemetria das invocações. [Casos de uso da autenticação](Application/Authentication).

## Inicialização e persistência

Runtime__Environment=hom|prd e AWS_REGION=us-east-1 são obrigatórios ao inicializar autenticação real. Ausente/vazio/inválido falha, sem appsettings de banco/JWT ou alternativa local. O SDK usa a cadeia padrão de credenciais. Construir o handler/bootstrap não lê a configuração de autenticação; a primeira chamada de corpo válido pede o runtime. Observabilidade pode ser criada antes dessa leitura.

SSM String/WithDecryption=false fornece nove campos de banco/JWT e um segundo lote com alias/contrato email/v1. Banco/JWT: jwt-secret-arn/issuer/audience em base/v2 e endpoint/port/auth-database-name/auth-secret-arn/auth-db-user/ssl-mode em database/v2. AWSCURRENT fornece JWT e credencial mecanica_auth; não usa Secret administrativo/database-api. Os valores ficam em memória e a inicialização bem-sucedida é reutilizada por handler. Falha não é armazenada como sucesso e permite nova tentativa; mudanças de Secret exigem nova inicialização.

Leitura AWS tem prazo de oito segundos e retries Standard existentes. Handler reserva um segundo do RemainingTime para resposta. Conexão/comando têm cinco segundos cada, sujeitos ao prazo total. NpgsqlDataSource é fábrica reutilizável, Pooling=false/TLS VerifyFull/GssEncryptionMode=Disable; cada chamada ao store/lookup abre e descarta sua conexão, compartilhada pelos comandos da operação, inclusive em erro/cancelamento. CA pública está em [Infrastructure/Certificates/rds-ca.pem](Infrastructure/Certificates/rds-ca.pem).

A função lê e grava users, customer_access, customer_auth_challenges e customer_auth_request_limits em mecanica_identity. customer_access recebe UUID, nome, documento, e-mail, situação e revisão por Invoke privado no alias live. A AuthFunction revoga o acesso removendo os dados cadastrais do registro e preservando UUID, estado e revisão. A API mantém o cadastro operacional em seu próprio database.

## Observabilidade

[Manifesto](AuthFunction/Observability/observability.json) configura regras/allowlists/filas e mensagens. SAM fixa OTel, X-Ray e New Relic sempre ativos; sem toggles de workflow. Uma linha JSON técnica por conclusão, com status/categoria/duração/IDs, mais TraceId/SpanId quando habilitado. Sem documento, token, payload, mensagem original ou stack trace.

Somente W3C traceparent seleciona pai OTLP; runtime/cabeçalho X-Ray não são pais da aplicação. Invocação → PostgreSQL e logs correlacionados; AlwaysOn coleta mesmo com pai não amostrado. Baggage/tracestate descartados. X-Ray/polling segue diagnóstico independente, sem árvore unificada prometida.

Layer Collector 0.22.0 (Collector 0.151.0) recebe OTLP em loopback e usa decouple, sem batch periódico adicional. Flush da aplicação compartilha até 500 ms entre sinais e preserva ao menos 500 ms para resposta. Filas limitadas/freeze/encerramento podem perder dados; sem entrega única/replay. Extensão lê License Key do Secrets Manager pela mesma role da função, sem chave em ZIP/variáveis/pipeline.

Mecanica.Auth mede solicitações de código e confirmações/duração por resultado (incluindo code-requested/rate-limited); seu total não é número de logins, que requer outcome=authenticated; Mecanica.Integrations mede acessos PostgreSQL/SSM/Secrets, separando operação/finalidade/resultado. Uma chamada lógica AWS é contada depois dos retries internos, não por tentativa de transporte.

## Workflows, artefatos e operação AWS

| Entrada | Operação |
|---|---|
| [CI](.github/workflows/serverless-ci.yml) | PR para develop/main ou execução manual. Compila a solução uma vez e mostra testes e validações SAM de Auth e Email em etapas próprias. |
| [Deploy](.github/workflows/serverless-deploy.yml) | Manual com `environment` e `component` (`auth`, `email` ou `all`). O campo `artifact_commit` é opcional. |
| [Destroy](.github/workflows/serverless-destroy.yml) | Manual com `environment` e `component`. A seleção inicial é `auth`. |

No Deploy, deixe `artifact_commit` vazio para publicar e implantar o SHA da execução. Para reaplicar uma revisão, informe o SHA completo já publicado para o componente e ambiente. A opção `all` usa o mesmo SHA para as duas stacks e implanta Email antes de Auth. Com o SHA preenchido, o workflow baixa o template com checksum e usa o VersionId do ZIP já publicado. O resumo registra o modo da execução, o SHA selecionado, o ZIP e a versão efetiva do alias. O SAM aceita reaplicações sem mudanças.

Em ambiente vazio, conclua base/SMTP4dev e database-provision antes de executar Deploy com `component=all`. A implantação isolada de Auth exige Email já disponível. Antes de implantar a API, confirme as duas funções e a correspondência entre `auth/v2/api-sync-version` e a versão numérica do alias `live`.

Em Destroy, `all` remove Auth/Authorizer antes de Email. Auth exige Gateway/VPC Link ausentes. Email exige também os cinco workloads, a API legada e Auth/Authorizer removidos; caso ainda existam, a operação registra o bloqueio e pode ser retomada com `component=email` depois da remoção. A conferência tem identidade própria de leitura e não amplia a edição das roles dos componentes. Deploy e Destroy compartilham uma fila por ambiente. Os Environments GitHub, as permissões OIDC e as aprovações existentes se aplicam a cada operação. Use develop/hom ou main/prd. CI preserva os checks obrigatórios `configuration` e `dotnet`. Role CI somente leitura do pacote. Os Environments fornecem `AWS_ROLE_ARN` para Auth e `AWS_EMAIL_ROLE_ARN` para Email.

Auth usa o SG da base e uma role persistente do bootstrap. O Gateway invoca as rotas de identidade pelo alias `live` da AuthFunction. O catálogo `auth/v2/invocation-arn` e o output SAM `InvocationArn` apontam para esse alias; `function-version` e `api-sync-version=1:<versão>` conservam a versão numérica para rastreabilidade e sincronização privada.

Para adotar a REQ-08-09, aplique primeiro as permissões do bootstrap de Infraestrutura, publique uma nova revisão deste template e implante Auth antes de reaplicar o Gateway. Artefatos antigos que publicam ARN numérico são rejeitados pelo provisionamento atual; não altere o conteúdo de um artefato já publicado. Após a troca, atualizar `live` com as mesmas rotas não exige novo deploy do Gateway. Mudanças de contrato público, destinos ou configuração de autenticação exigem `gateway-provision` com conferência de OpenAPI. A migração e uma atualização posterior do alias ainda precisam de evidência em Hom.

A stack auth também publica a Lambda Authorizer `mecanica-{ambiente}-jwt-authorizer` com alias `live`. As duas funções usam o mesmo ZIP imutável, com handlers e roles próprios. A Authorizer consulta somente os três parâmetros JWT do ambiente e o segredo em `AWSCURRENT`. Para JWTs válidos, o Gateway recebe `userId` e `role` no contexto autenticado. O parâmetro `auth/v2/authorizer-arn` aponta para o alias `live` e o provisionamento confere a versão publicada.

ZIP usa chave nativa sam/auth/ambiente/commit e bucket versionado. Template imutável fixa **Bucket/Key/Version** antes do checksum. Republicação idêntica conserva VersionId original após comparar ZIP/template; divergência ou template antigo sem Version exige commit novo. Provision confere a versão exata e SAM usa Code.S3ObjectVersion. A chave é gravável, mas nova versão corrente não altera a seleção publicada.

No SAM CLI 1.167.0, CodeUri objeto preserva ZIP no sam delete; stack/templates operacionais são removidos. Antes da exclusão, o template processado da própria stack é conferido: recursos compartilhados/desconhecidos, parâmetros de outro proprietário e código sem S3 ObjectVersion válido bloqueiam. Contratos, artefatos, bucket, IAM e SG da base persistem. Cada etapa confirma funções e rede removidas; Email confirma também a fila operacional e a DLQ, pertencentes à mesma stack. Uma stack já ausente permite repetir a conferência de rede, mas erros de acesso não são tratados como ausência. A ordem é Gateway/VPC Link → workloads e Auth/Authorizer → Email e sua fila → filas/bancos → base e SMTP4dev.

Na retomada de Email em DELETE_FAILED, o workflow pode reconciliar EmailFunctionOperationalEmail somente após inventário regional completo comprovar a ausência do UUID. A exclusão padrão recebe RetainResources restrito a esse logical ID ausente. Auth e Email aguardam até 20 minutos pela liberação das ENIs e regras de saída, com consultas a cada 15 segundos. Falhas de leitura e timeout ficam registradas e bloqueiam a conclusão. Os relatórios de fronteira, retomada e rede ficam no artefato do workflow.

Os chamadores fixam a revisão de Infraestrutura com as verificações. Publique-a e aplique bootstrap/base atualizados antes da próxima rodada. Relatórios JSON e resumos identificam o recurso que bloqueia o avanço; para confirmar uma remoção já efetuada, existe `verify-removal` em Infraestrutura. [Contrato de descarte](https://github.com/pknfelps/GerenciamentoMecanicaInfraestrutura/blob/develop/operations/environment-removal.md).

[Contratos SSM](https://github.com/pknfelps/GerenciamentoMecanicaSistema/blob/develop/docs/arquitetura/CONTRATOS_ENTRE_REPOSITORIOS.md) · [GitHub Actions](https://github.com/pknfelps/GerenciamentoMecanicaServerless/actions).

O endpoint de negócio, quando provisionado, vem de /mecanica/ambiente/gateway/v2/endpoint, não de Function URL própria. [Swagger/Postman](https://github.com/pknfelps/GerenciamentoMecanicaSistema/blob/develop/postman/README.md) pertencem à API e o contrato estático está neste repositório. Exemplos não garantem disponibilidade contínua; consultar o catálogo/execução do ambiente.

## EmailFunction local

A execução integrada local usa o Compose da API e o emulador Invoke do SAM. Inicializar db/smtp e o banco vazio conforme os READMEs da API e do banco. A rede padrão do Compose é gerenciamento-mecanica_default.

Na raiz Serverless, construir e iniciar a função em terminal dedicado com credenciais AWS fictícias. O template exige IDs fictícios somente para interpolação local; o emulador não provisiona recursos:

~~~powershell
sam build --template-file templates/email.yaml --build-dir artifacts/sam-email
$env:AWS_ACCESS_KEY_ID = 'local'
$env:AWS_SECRET_ACCESS_KEY = 'local'
$env:AWS_REGION = 'us-east-1'
$env:AWS_EC2_METADATA_DISABLED = 'true'
Remove-Item Env:AWS_SESSION_TOKEN, Env:AWS_PROFILE -ErrorAction SilentlyContinue
$parameters = @(
  'Environment=hom', 'ArtifactCommit=0000000000000000000000000000000000000000',
  'WorkloadSubnetIds=subnet-00000000000000001,subnet-00000000000000002',
  'EmailSecurityGroupId=sg-00000000000000001', 'NlbSecurityGroupId=sg-00000000000000002',
  'SmtpHost=smtp', 'SmtpPort=25', 'ZipKey=sam/email/hom/local.zip'
)
sam local start-lambda --template-file artifacts/sam-email/template.yaml --host 0.0.0.0 --port 3001 --docker-network gerenciamento-mecanica_default --parameter-overrides $parameters
~~~

O listener acessível ao container é exclusivo do ensaio local; limitar a porta 3001 ao computador/rede de desenvolvimento. A API no Docker Desktop usa Email__InvocationEndpoint=http://host.docker.internal:3001 e Email__FunctionName=EmailFunction. Encerrar o SAM com Ctrl+C. Credenciais fictícias não devem ser persistidas no perfil AWS; na inicialização real auth continua exigindo configuração AWS, sem alternativa de banco/JWT local. Os testes do handler usam bootstrap injetado.


### Sinais de falha, retentativa e compensação

A REQ-10-07 acrescenta resultados operacionais com dimensões fechadas e correlação em logs/traces. Consulte o [contrato dos sinais](EmailFunction/Observability/README.md) e as [evidências locais](docs/evidencias/req-10-07.md). O Collector de e-mail está configurado somente para Hom, conforme autorização do usuário; Prd permanece sem a nova ativação e permissões. Ingestão real continua dependente da próxima subida de Hom, sem deploy nesta tarefa.

### Correlação dos e-mails operacionais — REQ-10-04

O consumo SQS gera um span por mensagem e links W3C para a publicação, preservando o contexto de execução da Lambda quando disponível. Mensagens sem contexto válido iniciam traces novos. ACK parcial, retentativas e o transporte SMTP seguem o resultado de cada registro. A [documentação de observabilidade do e-mail](EmailFunction/Observability/README.md) descreve os identificadores sanitizados, as regressões locais e o aceite pendente de Hom.

## Coordenação do ciclo de ambiente

A [preparação da REQ-08-10](docs/evidencias/req-08-10-coordenacao.md) integra as entradas proprietárias ao coordenador com revisão congelada e trava global. O aceite integrado fica para o próximo ciclo autorizado de Hom.
