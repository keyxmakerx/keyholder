# kh-self: what Keyholder's lending token needs besides lending (decision 0001, "other vault needs").
# Its own health and renewal, and sealing the vault for "Shut it all down". Sealing is acceptable
# only because this OpenBao instance is dedicated to Keyholder.
path "auth/token/lookup-self" { capabilities = ["read"] }
path "auth/token/renew-self"  { capabilities = ["update"] }
path "sys/seal"               { capabilities = ["update", "sudo"] }
