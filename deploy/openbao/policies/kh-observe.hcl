# kh-observe: the observer token, used only by the layout and drift checks (decision 0001). It is a
# separate token from Keyholder's lending token. Nothing here can change the vault or read a value.
path "sys/auth"                            { capabilities = ["read"] }
path "sys/mounts/kv"                       { capabilities = ["read"] }
path "kv/config"                           { capabilities = ["read"] }
path "sys/policies/acl/keyholder"          { capabilities = ["read"] }
path "sys/policies/acl/kh-*"               { capabilities = ["read"] }
path "auth/token/roles/kh-loan"            { capabilities = ["read"] }
path "sys/audit"                           { capabilities = ["read", "sudo"] }
path "sys/config/auditing/request-headers" { capabilities = ["read", "sudo"] }
path "identity/entity/id"                  { capabilities = ["list"] }
path "identity/entity/id/*"                { capabilities = ["read"] }
path "auth/token/lookup-self"              { capabilities = ["read"] }
path "auth/token/renew-self"               { capabilities = ["update"] }
