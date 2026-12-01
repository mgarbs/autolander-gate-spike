#!/bin/sh
# Facts about one process, as one JSON line on stdout. Throwaway spike code (plan 08).
#
#   /bin/sh probe-process.sh <pid>
#
# Output fields: pid, ppid, pgid, image, parentImage, ancestors ([{ pid, image }], nearest first),
# commandLine, bootAt, hostVersions ({ claude, chatgpt }), error.
#
# `error` is null on success. When the process cannot be read the line is still printed, with
# `error` set and the fields that could not be read as null. bootAt, commandLine and hostVersions
# are null when they cannot be read and never set `error`.
#
# macOS only (/bin/sh there is bash 3.2 in POSIX mode). `ps -o comm=` prints the whole path of an
# executable; the reader takes the last path segment.

PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL

target="$1"

is_number() {
  case "$1" in
    '' | *[!0-9]*) return 1 ;;
    *) return 0 ;;
  esac
}

# Backslash and double quote are escaped; control characters cannot be part of a JSON string and
# are dropped.
json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\000-\037'
}

json_string() {
  if [ -z "$1" ]; then
    printf 'null'
  else
    printf '"%s"' "$(json_escape "$1")"
  fi
}

# One line "pid ppid pgid comm" for a process id, or nothing.
proc_row() {
  /bin/ps -o pid=,ppid=,pgid=,comm= -p "$1" 2>/dev/null | head -n 1
}

app_version() {
  /usr/bin/defaults read "/Applications/$1.app/Contents/Info" CFBundleShortVersionString 2>/dev/null | head -n 1
}

j_pid=null
j_ppid=null
j_pgid=null
j_ancestors=null
image=""
parent_image=""
command_line=""
error=""

if ! is_number "$target"; then
  error="usage: probe-process.sh <pid>"
else
  j_pid=$(printf '%s' "$target" | sed 's/^0*\([0-9]\)/\1/')    # a JSON number does not start with a zero
  row=$(proc_row "$target")
  if [ -z "$row" ]; then
    error="process $target not found"
  else
    read -r r_pid r_ppid r_pgid r_comm <<EOF
$row
EOF
    if is_number "$r_ppid" && is_number "$r_pgid"; then
      j_ppid="$r_ppid"
      j_pgid="$r_pgid"
      image="$r_comm"
      items=""
      current="$r_ppid"
      depth=0
      while [ "$current" -gt 0 ] && [ "$depth" -lt 32 ]; do
        a_row=$(proc_row "$current")
        [ -z "$a_row" ] && break
        read -r a_pid a_ppid a_pgid a_comm <<EOF
$a_row
EOF
        is_number "$a_pid" || break
        item="{\"pid\":$a_pid,\"image\":$(json_string "$a_comm")}"
        if [ -z "$items" ]; then
          items="$item"
          parent_image="$a_comm"
        else
          items="$items,$item"
        fi
        is_number "$a_ppid" || break
        current="$a_ppid"
        depth=$((depth + 1))
      done
      j_ancestors="[$items]"
    else
      error="unexpected ps output for process $target"
    fi
    command_line=$(/bin/ps -o command= -p "$target" 2>/dev/null | head -n 1)
  fi
fi

# kern.boottime prints "{ sec = 1763000000, usec = 0 } Thu Nov 13 ...".
boot_at=""
boot_sec=$(/usr/sbin/sysctl -n kern.boottime 2>/dev/null | sed -n 's/^{ sec = \([0-9][0-9]*\),.*/\1/p')
if is_number "$boot_sec"; then
  boot_at=$(date -u -r "$boot_sec" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)
fi

claude_version=$(app_version Claude)
chatgpt_version=$(app_version ChatGPT)
if [ -z "$chatgpt_version" ]; then
  chatgpt_version=$(app_version Codex)
fi

printf '{"pid":%s,"ppid":%s,"pgid":%s,"image":%s,"parentImage":%s,"ancestors":%s,"commandLine":%s,"bootAt":%s,"hostVersions":{"claude":%s,"chatgpt":%s},"error":%s}\n' \
  "$j_pid" "$j_ppid" "$j_pgid" "$(json_string "$image")" "$(json_string "$parent_image")" "$j_ancestors" \
  "$(json_string "$command_line")" "$(json_string "$boot_at")" "$(json_string "$claude_version")" "$(json_string "$chatgpt_version")" \
  "$(json_string "$error")"
exit 0
