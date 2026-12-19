# Audit devices for a throwaway dev server, matching deploy/openbao/config.hcl.
audit "file" "file/" {
  options {
    file_path = "/tmp/kh-dev-audit.log"
  }
}
audit "file" "stdout/" {
  options {
    file_path = "stdout"
  }
}
