# SPDX-License-Identifier: MIT OR Apache-2.0
# checks/lldap-reconcile-secrets.nix
#
# Runs the rendered reconcile script against a stand-in `curl` which records its arguments and its standard input, and holds it
# to two rules: the admin password and the session token never appear among the arguments (/proc shows those to every user),
# and both arrive unchanged, also with quotes, spaces or a line break in them.
{
  pkgs,
  helpers,
  fixtures,
  lldapReconcileModule,
}:

let
  script =
    (helpers.evalNixosModules [
      lldapReconcileModule
      fixtures.bareStubs
      {
        nixiam.lldapReconcile = {
          enable = true;
          credentialFile = "/build/password";
        };
      }
    ]).systemd.services.nixiam-lldap-reconcile.serviceConfig.ExecStart;
in
pkgs.runCommand "nixiam-check-lldap-reconcile-secrets" { inherit script; } ''
  mkdir bin
  cat > bin/curl <<'CURL'
  #!${pkgs.runtimeShell}
  printf '%s\n' "$*" >> /build/args.log
  out= stdin=
  while [ $# -gt 0 ]; do
    case $1 in
      -o) out=$2; shift ;;
      @-) stdin=1 ;;
    esac
    shift
  done
  if [ -n "$stdin" ]; then
    cat > /build/stdin.tmp
    if grep -q '^Authorization: ' /build/stdin.tmp; then cat /build/stdin.tmp >> /build/headers.log; else cat /build/stdin.tmp > /build/login.json; fi
  fi
  case $out in
    "") ;;
    *) printf '%s' '{"token":"tok-secret \"q\" \u0027s x","data":{"users":[{"id":"admin","groups":[]}],"groups":[]}}' > "$out" ;;
  esac
  CURL
  chmod +x bin/curl
  printf '%s\n' 'pw-secret "double" '"'single'"'  two  spaces \ $HOME `id`' 'second line -@x ' > password
  # the script puts its own tool directory first on PATH: the stand-in goes before it
  sed 's|^ *export PATH=|export PATH=/build/bin:|' "$script" > run.sh
  grep -q '^export PATH=/build/bin:' run.sh
  # the one user of the stand-in directory is undeclared, so the run ends reporting drift (status 1)
  ${pkgs.bash}/bin/bash run.sh > out.log 2>&1 || grep -q 'finished WITH drift' out.log || { cat out.log; exit 1; }
  grep -q 'auth/simple/login' args.log
  grep -q 'api/graphql' args.log
  if grep -E 'pw-secret|tok-secret' args.log; then echo "FAIL: a secret is an argument of curl"; exit 1; fi
  # the file's trailing line break is not part of the password (as before); everything else is
  ${pkgs.jq}/bin/jq -j .password login.json > got
  printf '%s' "$(cat password)" > want
  cmp want got || { echo "FAIL: the password did not arrive unchanged"; cat login.json; exit 1; }
  grep -qxF "Authorization: Bearer tok-secret \"q\" 's x" headers.log
  touch $out
''
