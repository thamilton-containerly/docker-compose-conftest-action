package operations_test

import rego.v1
import data.main.warn

base_service := {
  "image": "nginx:1.27.5",
  "user": "1000",
  "security_opt": ["no-new-privileges:true"],
  "read_only": true,
  "healthcheck": {"test": ["CMD", "true"]},
  "restart": "unless-stopped",
  "networks": ["app_net"],
  "ports": ["127.0.0.1:8080:8080"],
  "deploy": {"resources": {"limits": {"cpus": "0.5", "memory": "256M"}}},
}

service_with(extra) := object.union(base_service, extra)

test_warn_missing_healthcheck if {
  msgs := warn with input as {"services": {"api": service_with({"healthcheck": null})}}
  "service \"api\" should define a healthcheck" in msgs
}

test_warn_missing_restart if {
  msgs := warn with input as {"services": {"api": service_with({"restart": ""})}}
  "service \"api\" should define a restart policy" in msgs
}

test_warn_missing_resources if {
  svc := object.remove(base_service, ["deploy"])
  msgs := warn with input as {"services": {"api": svc}}
  "service \"api\" should define CPU/memory constraints" in msgs
}

test_warn_missing_read_only if {
  msgs := warn with input as {"services": {"api": service_with({"read_only": false})}}
  "service \"api\" should define read_only: true where feasible" in msgs
}
