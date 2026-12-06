#!/usr/bin/env bash
set -euo pipefail

operation="$1"
environment="$2"
component="$3"
artifact_commit="${4:-}"

test "$GITHUB_REPOSITORY" = pknfelps/GerenciamentoMecanicaServerless
case "$environment:$GITHUB_REF" in
  hom:refs/heads/develop|prd:refs/heads/main) ;;
  *) echo '::error::Use develop/hom ou main/prd.'; exit 1 ;;
esac
case "$component" in
  auth|email|all) ;;
  *) echo '::error::Escolha auth, email ou all.'; exit 1 ;;
esac

case "$operation" in
  deploy)
    if [[ -n "$artifact_commit" ]]; then
      [[ "$artifact_commit" =~ ^[0-9a-f]{40}$ ]] &&
        git merge-base --is-ancestor -- "$artifact_commit" "$GITHUB_SHA" || {
          echo '::error::Informe o SHA completo de uma revisão publicada que pertence à branch selecionada.'
          exit 1
        }
    fi
    revision="${artifact_commit:-$GITHUB_SHA}"
    printf 'revision=%s\n' "$revision" >> "$GITHUB_OUTPUT"
    printf 'Deploy de %s em %s na revisão %s.\n' "$component" "$environment" "$revision" >> "$GITHUB_STEP_SUMMARY"
    ;;
  destroy)
    printf 'Descarte selecionado para %s em %s.\n' "$component" "$environment" >> "$GITHUB_STEP_SUMMARY"
    ;;
  *) exit 1 ;;
esac
