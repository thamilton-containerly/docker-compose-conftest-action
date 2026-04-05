package hygiene_test

import rego.v1
import data.main.deny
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

test_deny_latest_image if {
  msgs := deny with input as {"services": {"api": service_with({"image": "nginx:latest"})}}
  "service \"api\" must use a pinned image tag (not latest)" in msgs
}

test_deny_unpinned_image_without_tag if {
  msgs := deny with input as {"services": {"api": service_with({"image": "nginx"})}}
  "service \"api\" must use a pinned image tag (not latest)" in msgs
}

test_warn_broad_port_exposure if {
  msgs := warn with input as {"services": {"api": service_with({"ports": ["8080:8080"]})}}
  "service \"api\" exposes a port broadly: 8080:8080" in msgs
}

test_warn_missing_networks if {
  msgs := warn with input as {"services": {"api": service_with({"networks": []})}}
  "service \"api\" should declare explicit networks" in msgs
}

test_warn_naming_convention if {
  msgs := warn with input as {"services": {"API": base_service}}
  "service \"API\" should follow lower-case naming conventions" in msgs
}
