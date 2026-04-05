package security_test

import rego.v1
import data.main.deny

base_service := {
  "image": "nginx:1.27.5",
  "user": "1000",
  "security_opt": ["no-new-privileges:true"],
  "cap_add": [],
  "volumes": [],
}

service_with(extra) := object.union(base_service, extra)

test_deny_privileged if {
  msgs := deny with input as {"services": {"api": service_with({"privileged": true})}}
  "service \"api\" must not run as privileged" in msgs
}

test_deny_root_user if {
  msgs := deny with input as {"services": {"api": service_with({"user": "root"})}}
  "service \"api\" must set a non-root user" in msgs
}

test_deny_dangerous_capability if {
  msgs := deny with input as {"services": {"api": service_with({"cap_add": ["SYS_ADMIN"]})}}
  "service \"api\" adds dangerous capability \"SYS_ADMIN\"" in msgs
}

test_deny_missing_no_new_privileges if {
  msgs := deny with input as {"services": {"api": service_with({"security_opt": []})}}
  "service \"api\" must enable no-new-privileges" in msgs
}

test_deny_sensitive_mount if {
  msgs := deny with input as {"services": {"api": service_with({"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]})}}
  "service \"api\" mounts a sensitive host path: /var/run/docker.sock:/var/run/docker.sock" in msgs
}

test_allow_secure_service if {
  msgs := deny with input as {"services": {"api": base_service}}
  count(msgs) == 0
}
