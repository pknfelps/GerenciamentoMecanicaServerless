# Contratos SQS de EmailFunction

## Mensagens recebidas

- `SendEmail` de OS. [Esquema v1](https://github.com/pknfelps/GerenciamentoMecanicaOS/blob/develop/contracts/sqs/v1/SendEmail.schema.json)

## Compatibilidade

Os contratos começam em `schema_version: 1`. O consumidor aceita a ausência de campos opcionais conhecidos e ignora campos adicionais desconhecidos. Campos obrigatórios mantêm o mesmo tipo e significado dentro da versão.

Para uma mudança incompatível, publique um novo esquema e implante primeiro o consumidor com leitores para as duas versões. Depois publique a nova versão no produtor, mantendo o leitor anterior durante a janela de retenção e redrive.

Se a versão for desconhecida, o leitor devolve um erro com `message_type` e `schema_version`. O consumidor deve registrar esses campos e deixar a mensagem seguir a política de retentativa e DLQ. O `message_id` do corpo permanece o mesmo em cada reenvio.

`SendEmail` transporta notificações operacionais. O contrato privado de invocação também atende ao código de acesso e continua em [Contrato da EmailFunction](../../docs/AE5_EMAIL_FUNCTION.md).
