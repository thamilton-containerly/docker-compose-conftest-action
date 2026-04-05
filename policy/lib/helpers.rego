package main

import rego.v1

services := object.get(input, "services", {})

dangerous_caps := {
  "SYS_ADMIN",
  "NET_ADMIN",
  "SYS_PTRACE",
}

valid_user(svc) if {
  user := trim_space(object.get(svc, "user", ""))
  user != ""
  user != "0"
  lower(user) != "root"
}

has_no_new_privileges(svc) if {
  opts := object.get(svc, "security_opt", [])
  some opt in opts
  lower(trim_space(sprintf("%v", [opt]))) == "no-new-privileges:true"
}

has_healthcheck(svc) if {
  hc := object.get(svc, "healthcheck", null)
  hc != null
}

has_restart_policy(svc) if {
  policy := trim_space(object.get(svc, "restart", ""))
  policy != ""
}

has_read_only_fs(svc) if {
  object.get(svc, "read_only", false) == true
}

has_resource_controls(svc) if {
  trim_space(object.get(svc, "mem_limit", "")) != ""
}

has_resource_controls(svc) if {
  trim_space(object.get(svc, "mem_reservation", "")) != ""
}

has_resource_controls(svc) if {
  trim_space(object.get(svc, "cpus", "")) != ""
}

has_resource_controls(svc) if {
  deploy := object.get(svc, "deploy", {})
  resources := object.get(deploy, "resources", {})
  limits := object.get(resources, "limits", {})
  count(limits) > 0
}

has_resource_controls(svc) if {
  deploy := object.get(svc, "deploy", {})
  resources := object.get(deploy, "resources", {})
  reservations := object.get(resources, "reservations", {})
  count(reservations) > 0
}

is_unpinned_or_latest(image) if {
  image != ""
  endswith(lower(image), ":latest")
}

is_unpinned_or_latest(image) if {
  image != ""
  not contains(image, "@sha256:")
  not image_has_tag(image)
}

image_has_tag(image) if {
  parts := split(image, "/")
  last := parts[count(parts) - 1]
  contains(last, ":")
}

mount_targets_sensitive(vol) if {
  is_string(vol)
  parts := split(vol, ":")
  count(parts) >= 2
  host := parts[0]
  is_sensitive_host_path(host)
}

mount_targets_sensitive(vol) if {
  is_object(vol)
  lower(trim_space(object.get(vol, "type", ""))) == "bind"
  host := object.get(vol, "source", "")
  is_sensitive_host_path(host)
}

is_sensitive_host_path(host) if {
  host == "/"
}

is_sensitive_host_path(host) if {
  host == "/var/run/docker.sock"
}

is_sensitive_host_path(host) if {
  startswith(host, "/etc")
}

is_sensitive_host_path(host) if {
  startswith(host, "/proc")
}

is_sensitive_host_path(host) if {
  startswith(host, "/sys")
}

port_exposes_widely(p) if {
  is_string(p)
  startswith(p, "0.0.0.0:")
}

port_exposes_widely(p) if {
  is_string(p)
  regex.match("^[0-9]+:[0-9]+$", p)
}

port_exposes_widely(p) if {
  is_object(p)
  published := object.get(p, "published", null)
  published != null
  host_ip := object.get(p, "host_ip", "0.0.0.0")
  host_ip_exposes_widely(host_ip)
}

host_ip_exposes_widely(host_ip) if {
  host_ip == ""
}

host_ip_exposes_widely(host_ip) if {
  host_ip == "0.0.0.0"
}

host_ip_exposes_widely(host_ip) if {
  host_ip == "::"
}
