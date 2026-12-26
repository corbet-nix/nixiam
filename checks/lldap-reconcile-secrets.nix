# SPDX-License-Identifier: MIT OR Apache-2.0
# checks/lldap-reconcile-secrets.nix
#
# Runs the rendered reconcile script against a stand-in `curl` which records its arguments and its standard input, and holds it
# to one rule: the admin password and the session token never appear among the arguments (/proc shows those to every user).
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
  [ -z "$stdin" ] || cat >> /build/stdin.log
  case $out in
    "") ;;
    *) printf '%s' '{"token":"tok-secret","data":{"users":[{"id":"admin","groups":[]}],"groups":[]}}' > "$out" ;;
  esac
  CURL
  chmod +x bin/curl
  printf 'pw-secret\n' > password
  # the script puts its own tool directory first on PATH: the stand-in goes before it
  sed 's|^ *export PATH=|export PATH=/build/bin:|' "$script" > run.sh
  grep -q '^export PATH=/build/bin:' run.sh
  # the one user of the stand-in directory is undeclared, so the run ends reporting drift (status 1)
  ${pkgs.bash}/bin/bash run.sh > out.log 2>&1 || grep -q 'finished WITH drift' out.log || { cat out.log; exit 1; }
  grep -q 'auth/simple/login' args.log
  grep -q 'api/graphql' args.log
  if grep -E 'pw-secret|tok-secret' args.log; then echo "FAIL: a secret is an argument of curl"; exit 1; fi
  grep -q '"password": *"pw-secret"' stdin.log
  grep -qx 'Authorization: Bearer tok-secret' stdin.log
  touch $out
''
