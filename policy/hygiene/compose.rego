package main

import rego.v1

deny contains msg if {
  some name, svc in services
  image := object.get(svc, "image", "")
  is_unpinned_or_latest(image)
  msg := sprintf("service %q must use a pinned image tag (not latest)", [name])
}

warn contains msg if {
  some name, svc in services
  some p in object.get(svc, "ports", [])
  port_exposes_widely(p)
  msg := sprintf("service %q exposes a port broadly: %v", [name, p])
}

warn contains msg if {
  some name, svc in services
  networks := object.get(svc, "networks", null)
  networks == null
  msg := sprintf("service %q should declare explicit networks", [name])
}

warn contains msg if {
  some name, svc in services
  networks := object.get(svc, "networks", [])
  count(networks) == 0
  msg := sprintf("service %q should declare explicit networks", [name])
}

warn contains msg if {
  some name, _ in services
  not regex.match("^[a-z0-9][a-z0-9_-]*$", name)
  msg := sprintf("service %q should follow lower-case naming conventions", [name])
}
