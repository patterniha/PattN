# shellcheck shell=sh
# PattN: curl and wget for the packaging scripts, with a second way to get the files of raw.githubusercontent.com.
#
# That server sometimes refuses a file (503) for minutes: each address belongs to one of its cache servers, and while
# that one is full, every new try is refused as well. Such a file then comes by git, from github.com itself.
#
# Source this file (it needs no bash), or name it in BASH_ENV, as package-zip.yml does for all its steps. The functions
# take the arguments of the programs. github-download.ps1 does the same for PowerShell.

# Gets the file of a curl or wget call that writes a file of raw.githubusercontent.com, or of that server's other
# address, github.com/<owner>/<repository>/raw/, with -o, -O or --output. Fails at once for any other call, like one
# with more than one address.
raw_download() (
  address="" output="" previous=""
  for argument in "$@"; do
    case "$previous" in
      -o | -O | --output) output="$argument" ;;
    esac
    case "$argument" in
      https://* | http://*)
        [ -z "$address" ] || exit 1
        address="$argument"
        ;;
    esac
    previous="$argument"
  done
  case "$address" in
    https://raw.githubusercontent.com/* | https://github.com/*/*/raw/*) ;;
    *) exit 1 ;;
  esac
  case "$output" in
    "" | - | https://*) exit 1 ;;
  esac

  if command curl -fsSL --retry 2 -o "$output" "$address"; then
    echo "[+] $address" >&2
    exit 0
  fi

  # <owner>/<repository>/[raw/]<ref>/<path>, with a ref like master or refs/heads/master
  path="${address#https://*/}"
  owner="${path%%/*}"
  path="${path#*/}"
  repository="${path%%/*}"
  path="${path#*/}"
  path="${path#raw/}"
  ref="${path%%/*}"
  path="${path#*/}"
  if [ "$ref" = refs ]; then
    ref="refs/${path%%/*}"
    path="${path#*/}"
    ref="$ref/${path%%/*}"
    path="${path#*/}"
  fi

  work="$(mktemp -d)" || exit 1
  trap 'rm -rf "$work"' EXIT
  if git init -q "$work" &&
    git -C "$work" remote add origin "https://github.com/$owner/$repository" &&
    GIT_TERMINAL_PROMPT=0 git -C "$work" fetch -q --depth 1 --no-tags --filter=blob:none origin "$ref" &&
    git -C "$work" cat-file blob "FETCH_HEAD:$path" > "$work/file" &&
    cp "$work/file" "$output"; then
    echo "[+] $address (by git)" >&2
    exit 0
  fi
  exit 1
)

# Names the file when it cannot be downloaded at all
curl() {
  raw_download "$@" || command curl --retry 8 --retry-max-time 300 "$@" || (
    code="$?"
    echo "[!] Failed: curl $*" >&2
    exit "$code"
  )
}

wget() {
  raw_download "$@" || command wget --retry-on-http-error=429,500,502,503,504 "$@"
}
