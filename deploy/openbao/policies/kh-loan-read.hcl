# kh-loan-read: the only policy a loan token ever carries (decision 0001).
# @TOKEN_AUTH_ACCESSOR@ is replaced with the accessor of the token auth mount, for example auth_token_1a2b3c4d.
path "kv/data/kh/{{identity.entity.aliases.@TOKEN_AUTH_ACCESSOR@.name}}" {
  capabilities      = ["read"]
  denied_parameters = { "version" = [] }
}
