# EmailFunction — transporte SMTP centralizado

Recebe o contrato Invoke v1 de código de acesso, orçamento ou mudança de status e o contrato SQS v1 `SendEmail` de OS; valida o envelope e transmite uma mensagem ao SMTP4dev. Não consulta banco, emite JWT, monta conteúdo de negócio ou oferece endpoint público.

Handler: `GerenciamentoMecanica.Serverless.EmailFunction::GerenciamentoMecanica.Serverless.EmailFunction.EventHandler::HandleAsync`.

A resposta `captured` confirma a aceitação SMTP do DATA, sem afirmar entrega externa ou persistência. Erros tratados usam `invalid-request`, `smtp-unavailable`, `timeout` ou `technical-failure`, sem detalhes internos. Configuração/transporte reutilizados; conexão SMTP própria por invocação, sem autenticação, TLS, retry ou relay externo. Orçamento compartilhado de até três segundos, limitado pelo tempo restante menos um segundo para resposta.

| Variável | Valor |
|---|---|
| Email__SmtpHost | Obrigatória, hostname/IP sem esquema ou porta |
| Email__SmtpPort | 25 por padrão; AWS recebe 2525 do catálogo da base |
| Email__SenderName | Mecânica por padrão |
| Email__SenderEmail | noreply@mecanica.local por padrão |
| Runtime__Environment | Ausente localmente ou hom/prd; nesses ambientes exige AWS_REGION=us-east-1 |

O payload não escolhe remetente, conexão, credenciais ou anexos. Um JSON técnico de conclusão por invocação, sem destinatário, código, corpo, configuração ou exceção completa. Sob o formato JSON nativo da Lambda, o JSON da aplicação aparece no campo `message` do registro da plataforma.

## Notificações operacionais — REQ-03-16

O SAM vincula a fila operacional existente à função com `BatchSize: 1` e `ReportBatchItemFailures`. O handler aceita lotes de até dez registros, mantém um orçamento compartilhado e devolve em `batchItemFailures` somente os IDs de transporte que falharam. Um sucesso só é confirmado após a aceitação SMTP. Envelope inválido, versão desconhecida, falha SMTP ou timeout não são confirmados. A função não chama `DeleteMessage`: o poller gerenciado confirma os sucessos. O Invoke privado continua retornando o contrato anterior.

A fila conserva visibilidade de 60 segundos e redrive após cinco recebimentos para sua DLQ operacional. Os logs correlacionam `message_id`, `order_id`, versão, ID SQS e request ID Lambda, sem dados do destinatário ou mensagem de exceção. SQS/SMTP têm entrega ao menos uma vez; uma aceitação SMTP seguida de perda da confirmação pode produzir novo envio.

Antes do provisionamento, aplique a alteração de bootstrap em Infraestrutura que concede à pipeline o gerenciamento do vínculo da EmailFunction do próprio ambiente. A role runtime já possui o consumo da fila. Implante o consumidor antes do publicador em OS.

Para os testes completos locais, inicie em Infraestrutura `python local/saga/sqs.py up --include-email`, defina `SAGA_SQS_TEST_MANIFEST` com o caminho absoluto de `.aws-emulator/saga/endpoints.json` e execute `dotnet test EmailFunctionTests -c Release`. Docker precisa estar disponível para SMTP4dev. Os testes verificam captura SMTP, confirmação após sucesso e cinco falhas até a DLQ em SQS local. O evento/ack do poller é simulado no teste; valide o vínculo gerenciado e a captura no SMTP4dev de Hom na próxima subida. Execute separadamente dos testes de OS e encerre o perfil com `python local/saga/sqs.py down`.

[Contrato Invoke](https://github.com/pknfelps/GerenciamentoMecanicaSistema/blob/develop/docs/arquitetura/CONTRATOS_AUTENTICACAO_E_EMAIL.md) · [Execução local](../README.md#emailfunction-local) · [SAM privado](../templates/email.yaml).
