# keyholder: Keyholder's own token (decision 0001). It can write keys, mint loans through one role,
# and look up or revoke tokens by accessor. It cannot read a value or write a policy.
path "auth/token/create/kh-loan"  { capabilities = ["update"] }
path "auth/token/lookup-accessor" { capabilities = ["update"] }
path "auth/token/revoke-accessor" { capabilities = ["update"] }
path "kv/data/kh/*"               { capabilities = ["create", "update"] }
path "kv/metadata/kh/*"           { capabilities = ["delete", "list"] }
