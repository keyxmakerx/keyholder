# OpenBao server configuration for Keyholder's own, dedicated vault (threat model rule 2).
#
# Storage is Raft: the `file` backend is gone from recent OpenBao. Audit devices are declared here
# because OpenBao refuses to enable them through the API; Keyholder's drift check expects exactly
# these two (crates/kh-vault/src/layout.rs, Layout::default_audit_devices).

ui            = false
disable_mlock = true # recommended with Raft; keep swap off on the host instead
api_addr      = "https://openbao:8200"
cluster_addr  = "https://openbao:8201"

storage "raft" {
  path    = "/openbao/file"
  node_id = "kh-bao-1"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_cert_file   = "/openbao/tls/server.crt"
  tls_key_file    = "/openbao/tls/server.key"
  tls_min_version = "tls12"
}

# The local audit trail, kept with the vault. Keyholder reads it and matches every key read with an
# approved loan (deploy/README.md, "The audit match"). For that the group can read the file, and token
# accessors are written plainly: an accessor names a token but cannot use it. Tokens and values are
# still hashed.
audit "file" "file/" {
  description = "Local audit log"
  options {
    file_path     = "/openbao/logs/audit.log"
    mode          = "0640"
    hmac_accessor = "false"
  }
}

# The same lines on stdout, for the container log driver to ship off the host.
audit "file" "stdout/" {
  description = "Audit log on stdout, for shipping"
  options {
    file_path = "stdout"
  }
}

# To ship directly to a log collector instead, add a socket device and add it to Keyholder's
# expected layout. If every audit device fails, OpenBao refuses requests: that fails closed.
#
# audit "socket" "socket/" {
#   options {
#     address     = "logs.internal:9090"
#     socket_type = "tcp"
#   }
# }
