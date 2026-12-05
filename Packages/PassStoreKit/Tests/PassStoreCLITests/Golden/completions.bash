# bash completion for passstore. Install with:
#   passstore completions bash > ~/.local/share/bash-completion/completions/passstore
# or source it from ~/.bashrc.

_passstore() {
  local cur prev verb opts i
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  if [[ $COMP_CWORD -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "status list get copy run scan install uninstall completions help --version --help" -- "$cur") )
    return 0
  fi
  verb="${COMP_WORDS[1]}"
  if [[ $verb == run ]]; then
    for (( i = 2; i < COMP_CWORD; i++ )); do
      if [[ ${COMP_WORDS[i]} == -- ]]; then
        if [[ $i -eq $(( COMP_CWORD - 1 )) ]]; then
          COMPREPLY=( $(compgen -c -- "$cur") )
        else
          COMPREPLY=( $(compgen -f -- "$cur") )
        fi
        return 0
      fi
    done
  fi
  case "$prev" in
    --dir)
      COMPREPLY=( $(compgen -d -- "$cur") )
      return 0
      ;;
    --env|--field|--item|--var|--workspace)
      return 0
      ;;
  esac
  case "$verb" in
    status)
      opts="--help"
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
      fi
      ;;
    list)
      opts="--workspace --env --include-archived --json --help"
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
      fi
      ;;
    get)
      opts="--workspace --env --item --field --reveal --json --include-archived --help"
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
      fi
      ;;
    copy)
      opts="--workspace --env --item --field --include-archived --help"
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
      fi
      ;;
    run)
      opts="--workspace --env --item --var --no-override --allow-reserved --include-archived --help"
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
      else
        COMPREPLY=( $(compgen -c -- "$cur") )
      fi
      ;;
    scan)
      opts="--staged --strict --help"
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
      else
        COMPREPLY=( $(compgen -f -- "$cur") )
      fi
      ;;
    install)
      opts="--dir --force --help"
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
      fi
      ;;
    uninstall)
      opts="--dir --help"
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
      fi
      ;;
    completions)
      opts="--help"
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
      else
        COMPREPLY=( $(compgen -W "zsh bash fish" -- "$cur") )
      fi
      ;;
    help)
      opts="--help"
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
      else
        COMPREPLY=( $(compgen -W "status list get copy run scan install uninstall completions help references exit-codes" -- "$cur") )
      fi
      ;;
  esac
  return 0
}
complete -o default -F _passstore passstore
