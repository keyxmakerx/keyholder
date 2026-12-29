# Audit devices for a throwaway dev server, matching deploy/openbao/config.hcl.
audit "file" "file/" {
  options {
    file_path     = "/openbao/logs/audit.log"
    hmac_accessor = "false"
  }
}
audit "file" "stdout/" {
  options {
    file_path = "stdout"
  }
}
