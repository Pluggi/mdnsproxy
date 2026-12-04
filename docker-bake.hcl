variable "REGISTRY" {
  default = "docker.io/pluggi"
}

variable "IMAGE_NAME" {
  default = "mdns-bridge"
}

variable "TAG" {
  default = "latest"
}

group "default" {
  targets = ["mdns-bridge"]
}

target "mdns-bridge" {
  context    = "."
  dockerfile = "Dockerfile"
  platforms  = ["linux/amd64", "linux/arm64"]
  tags       = ["${REGISTRY}/${IMAGE_NAME}:go${TAG}"]
  output     = ["type=registry"]

  cache-from = [
    "type=registry,ref=${REGISTRY}/${IMAGE_NAME}:buildcache"
  ]
  cache-to = [
    "type=registry,ref=${REGISTRY}/${IMAGE_NAME}:buildcache,mode=max"
  ]
}
