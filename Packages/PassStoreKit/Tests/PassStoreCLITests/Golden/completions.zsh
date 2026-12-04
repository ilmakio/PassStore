#compdef passstore
# zsh completion for passstore. Install with:
#   passstore completions zsh > "${fpath[1]}/_passstore"

_passstore() {
  local curcontext="$curcontext" state line
  local -a commands
  commands=(
    'status:Show whether PassStore is running and locked, and both versions.'
    'list:List items: titles, workspaces, environments and field names, never values.'
    'get:Print one value.'
    'copy:Copy one value to the clipboard from PassStore; the value never passes through the terminal.'
    'run:Run a command with variables from the vault in its environment.'
    'scan:Check files for values that are in the vault.'
    'install:Put a passstore link on your PATH that points into PassStore.app.'
    'uninstall:Remove the passstore links that install created.'
    'completions:Print a shell completion script.'
    'help:Show help for a command or topic.'
  )
  _arguments -C \
    '(- *)--version[print the version]' \
    '(- *)'{-h,--help}'[show help]' \
    '1: :->command' \
    '*:: :->arguments' && return
  case $state in
    command)
      _describe -t commands 'passstore command' commands
      ;;
    arguments)
      curcontext="${curcontext%:*:*}:passstore-$words[1]:"
      case $words[1] in
        status)
          _arguments -s \
            '(- *)'{-h,--help}'[show help]'
          ;;
        list)
          _arguments -s \
            '(- *)'{-h,--help}'[show help]' \
            '--workspace=[Workspace name, or - for items in no workspace]:name:' \
            '--env=[Environment title (Local, Dev, Staging, Prod or a custom one), or - for any]:title:' \
            '--include-archived[Also match archived items]' \
            '--json[Print JSON]'
          ;;
        get)
          _arguments -s \
            '(- *)'{-h,--help}'[show help]' \
            '--workspace=[Workspace name, or - for items in no workspace]:name:' \
            '--env=[Environment title (Local, Dev, Staging, Prod or a custom one), or - for any]:title:' \
            '--item=[Item title]:title:' \
            '--field=[Field key or label. Without it, the items single sensitive field]:key:' \
            '--reveal[Allow printing to a terminal, and end the value with a newline]' \
            '--json[Print {"ref" - …, "value" - …} and a newline]' \
            '--include-archived[Also match archived items]' \
            '1:reference:'
          ;;
        copy)
          _arguments -s \
            '(- *)'{-h,--help}'[show help]' \
            '--workspace=[Workspace name, or - for items in no workspace]:name:' \
            '--env=[Environment title (Local, Dev, Staging, Prod or a custom one), or - for any]:title:' \
            '--item=[Item title]:title:' \
            '--field=[Field key or label. Without it, the items single sensitive field]:key:' \
            '--include-archived[Also match archived items]' \
            '1:reference:'
          ;;
        run)
          _arguments -s \
            '(- *)'{-h,--help}'[show help]' \
            '--workspace=[Workspace name, or - for items in no workspace]:name:' \
            '--env=[Environment title (Local, Dev, Staging, Prod or a custom one), or - for any]:title:' \
            '*--item=[Use only this .env item (repeatable)]:title:' \
            '*--var=[Set NAME to the value REF names, from any kind of item (repeatable)]:name=ref:' \
            '--no-override[Keep a variables inherited value when the vault defines it too]' \
            '--allow-reserved[Allow names such as PATH, DYLD_* and LD_*]' \
            '--include-archived[Also match archived items]' \
            '(-)1:command:_command_names -e' \
            '(-)*::arguments:_normal'
          ;;
        scan)
          _arguments -s \
            '(- *)'{-h,--help}'[show help]' \
            '--staged[Check the files staged in the current git repository (what the next commit will contain)]' \
            '--strict[With --staged - fail when the check cannot run (PassStore locked, not running, or no answer)]' \
            '*:file:_files'
          ;;
        install)
          _arguments -s \
            '(- *)'{-h,--help}'[show help]' \
            '--dir=[Create the link in this directory]:directory:_directories' \
            '--force[Install even when PassStore.app is on a mounted volume (a disk image), where the link breaks once it is ejected]'
          ;;
        uninstall)
          _arguments -s \
            '(- *)'{-h,--help}'[show help]' \
            '--dir=[Look only in this directory]:directory:_directories'
          ;;
        completions)
          _arguments -s \
            '(- *)'{-h,--help}'[show help]' \
            '1:shell:(zsh bash fish)'
          ;;
        help)
          _arguments -s \
            '(- *)'{-h,--help}'[show help]' \
            '1:topic:(status list get copy run scan install uninstall completions help references exit-codes)'
          ;;
      esac
      ;;
  esac
}

if [[ $zsh_eval_context[-1] == loadautofunc ]]; then
  _passstore "$@"
else
  compdef _passstore passstore
fi
