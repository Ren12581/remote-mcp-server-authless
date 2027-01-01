# Real image QA run 1 and targeted launch correction

Run https://github.com/Ren12581/remote-mcp-server-authless/actions/runs/53078007847 , fixed e89750802241b0cff397e645898c228a0536dd05, actually completed:
- Docker build successful, local image size 71,466,515 bytes.
- Build manifest SHA256 6d4703074a513f69a94dac6b410a7123a0efc73c809ad3928833ed1340efc27a; config SHA256 5ce48e339ff6d81c4e5c815d1e030e152fea6cb218abe1a392a6459023f4e4c7.
- Actual image upstream ELF/dependencies and QA mock absent passed.
- Actual TLS Postgres normal startup refuses missing row passed.
- Actual explicit one-time owner initialization and runtime no INSERT/DDL/DELETE passed.
- Production entrypoint initial container exited 127 at `setpriv: failed to execute HOME=/run/yuejing-mobile/home: No such file or directory`. Root cause: moved clean-env before setpriv but left HOME/XDG assignments after setpriv flags, making HOME a command. HTTP, UID/process checks, metadata, resource snapshot and replacement had not been reached. Overall first run failed.

The focused correction moves all nonsecret HOME and XDG assignments inside env before setpriv and explicitly removes initialization credentials too. Other launch commands checked: guard env -i before setpriv, gateway environment assignments before direct setpriv/exec, nginx env -i. No production fake-login flag or alternate auth was added. Same fixture assertions remain unchanged.

Local actual setpriv + Python command-boundary proof (unprivileged same UID/keep-groups, real container uses root/clear-groups) executed exit0:
- Corrected clean env assignments execute setpriv/Python; HOME/XDG correct and secret variables absent.
- Guard minimal env precedes executable.
- Gateway synthetic runtime-only env and cleaned child.
- Nginx-style clean env ordering.

Proof script `mobile-catalog/qa/check-launch-order.sh` is CI/local test-only and excluded from Docker context. A single additional standard free runner was approved solely to repeat the same real image/fixture after this precise startup correction. No registry push/real account/production service deployment. Do not call the first partial pass complete.
