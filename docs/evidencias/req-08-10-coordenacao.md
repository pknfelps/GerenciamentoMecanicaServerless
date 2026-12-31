# REQ-08-10 — Integração ao coordenador

Preparação local para subida/atualização/descarte coordenados, sem execução no ambiente.

As entradas deploy/destroy recebem expected_revision, operation_id, operation_step e environment_lock. A revisão deve corresponder ao SHA capturado pelo GitHub na branch do ambiente. O run-name permite correlação com a etapa exata. A chamada reutilizável de Infraestrutura está fixada no mesmo commit dos scripts/contratos.

Uma execução avulsa adquire a trava global e só libera seu próprio recibo após sucesso. Um filho do coordenador apenas verifica o recibo herdado; não libera a trava do pai. Falha/cancelamento preserva a trava para conferência do estado pelo operador. Não remover a trava enquanto houver jobs ou operações de recursos ativos.

Publicação e SAM verificam a trava em cada job autenticado; o deploy registra ArtifactCommit e versões de função/Authorizer em serverless-deploy.json.

Integrar Infraestrutura primeiro e este proprietário depois. Preservar o SHA referenciado ou atualizar os pins se o commit for reescrito. Bootstrap/IAM, configuração do GitHub App coordenador e registro das novas entradas na main precisam estar prontos antes da execução real. Planos e aprovações permanecem sob os workflows proprietários.

[Contrato, grafos, recuperação, configuração e limites](https://github.com/pknfelps/GerenciamentoMecanicaInfraestrutura/blob/develop/operations/environment-cycle.md). O modo plan do coordenador é offline; run/resume operam o ambiente e exigem autorização. O teste integrado e a prova OIDC/IAM/App ficam para a próxima rodada de Hom. Nenhum código de aplicação ou SQL mudou nesta preparação.

Verificações locais: YAML/actionlint, sintaxe Bash e compatibilidade dos inputs/pins com os reutilizáveis. Serverless também executa a suíte completa de scripts/configuração. A suíte operacional e os testes Terraform simulados estão centralizados em Infraestrutura; consultar suas evidências da REQ-08-10 para resultados e contagens finais.

Revisão fixada de Infraestrutura: `323b16ce6f38fd887b4ac03371915ed783024504`.

## Confirmação e liberação no descarte avulso

A continuação do descarte de Hom em 31/12/2026 removeu Email, mas o GitHub pulou `confirm-email` e `release`: o ramo Auth não selecionado era ancestral e a confirmação ainda dependia do `success()` implícito. A confirmação externa comprovou a remoção antes da recuperação condicional daquela trava; isso não altera o resultado histórico do workflow nem substitui a correção abaixo.

`confirm-auth` e `confirm-email` agora têm condição explícita `!cancelled()`, exigem a aquisição/verificação bem-sucedida da trava, a seleção do respectivo componente e sucesso do seu destroy. Assim, o ramo não selecionado pode ficar `skipped` sem impedir a confirmação selecionada. Com `all`, a checagem de Email continua dependendo do sucesso de `confirm-auth`.

`release` exige recibo próprio, lease bem-sucedida e ausência de cancelamento. Para `auth` ou `email`, exige destroy e confirmação bem-sucedidos do componente escolhido e o outro ramo pulado. Para `all`, exige sucesso das duas remoções e confirmações. Falha, cancelamento ou etapa selecionada pulada mantém a trava para conferência. Um filho do coordenador continua sem recibo próprio e não libera a trava herdada.

Regressões em `scripts/serverless/test_destroy_schedule.py` avaliam as condições do YAML real em um modelo local do DAG, incluindo o guard implícito e ancestrais pulados. Cobrem Auth/Email/all, falha e cancelamento em cada etapa selecionada, confirmação/remoção pulada, cancelamento global e recibo herdado. O modelo não é o runner do GitHub nem uma prova de execução em Hom; actionlint verifica separadamente a sintaxe das expressões. A suíte completa de scripts/configuração também conserva os testes do comando SAM e da telemetria.

Validar localmente com `python -m unittest discover -s scripts/serverless -p 'test_*.py' -v` (PyYAML, Bash e jq disponíveis) e actionlint. Esta correção não altera inputs, pins, IAM, templates SAM, código das funções ou os comandos de remoção. Não é necessário publicar novas funções para atualizar somente o workflow de descarte.

Validação local desta correção: 22 testes de scripts/configuração aprovados, zero falhos ou ignorados, incluindo oito regressões novas de encadeamento; actionlint 1.7.12 aprovado nos seis workflows; 49 verificações de sintaxe Bash aprovadas. Comparação estrutural do YAML com a revisão anterior confirmou alteração exclusiva dos três campos `if`; entradas, dependências, permissões, pins e argumentos dos reutilizáveis preservados. Os testes novos reproduziram a falha no YAML anterior antes da correção. Não houve alteração de runtime .NET ou templates SAM que exigisse repetir suas suítes de aplicação/compilação. Nenhum workflow remoto ou recurso de Hom foi operado.
