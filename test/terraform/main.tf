resource "random_string" "main" {
  length  = 4
  special = false
  upper   = false
}

# Azure
resource "azurerm_resource_group" "main" {
  name     = "test-${random_string.main.result}-cmkvs01"
  location = var.location

  tags = {
    project      = "cert-manager-key-vault-sync"
    auto-cleanup = tostring(var.auto_cleanup)
  }

  # Build Docker image before even trying to create Azure resources
  depends_on = [docker_registry_image.main]
}

resource "azurerm_kubernetes_cluster" "main" {
  name                      = "test${random_string.main.result}cmkvs01"
  location                  = azurerm_resource_group.main.location
  resource_group_name       = azurerm_resource_group.main.name
  dns_prefix                = "testcmkvs"
  kubernetes_version        = var.kubernetes_version
  oidc_issuer_enabled       = true
  workload_identity_enabled = true

  default_node_pool {
    name       = "system"
    node_count = 1
    vm_size    = "Standard_D2ds_v6"
    upgrade_settings {
      drain_timeout_in_minutes      = 0
      max_surge                     = "50%"
      node_soak_duration_in_minutes = 0
    }
  }

  node_provisioning_profile {
    mode = "Manual"
  }

  identity {
    type = "SystemAssigned"
  }
}

resource "azurerm_key_vault" "main" {
  name                          = "kvtest${random_string.main.result}cmkvs01"
  location                      = azurerm_resource_group.main.location
  resource_group_name           = azurerm_resource_group.main.name
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  sku_name                      = "standard"
  public_network_access_enabled = true
  rbac_authorization_enabled    = true
}

resource "azurerm_user_assigned_identity" "main" {
  name                = "uai-test${random_string.main.result}cmkvs01"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
}

resource "azurerm_federated_identity_credential" "main" {
  name                      = "test"
  audience                  = ["api://AzureADTokenExchange"]
  issuer                    = azurerm_kubernetes_cluster.main.oidc_issuer_url
  subject                   = "system:serviceaccount:cert-manager-key-vault-sync:cert-manager-key-vault-sync"
  user_assigned_identity_id = azurerm_user_assigned_identity.main.id
}

resource "azurerm_role_assignment" "cmkvs" {
  principal_id         = azurerm_user_assigned_identity.main.principal_id
  role_definition_name = "Key Vault Administrator"
  scope                = azurerm_key_vault.main.id
}

resource "azurerm_role_assignment" "test_runner" {
  principal_id         = data.azurerm_client_config.current.object_id
  role_definition_name = "Key Vault Secrets User"
  scope                = azurerm_key_vault.main.id
}

# Certificate
resource "random_string" "certificate" {
  count = var.certificate_amount

  length  = 24
  special = false
  upper   = false
  numeric = false
}

resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem   = tls_private_key.ca.private_key_pem
  is_ca_certificate = true

  subject {
    common_name  = "${var.certificate_organization} test CA"
    organization = var.certificate_organization
  }

  validity_period_hours = 24

  allowed_uses = [
    "cert_signing",
    "crl_signing",
  ]
}

resource "tls_private_key" "main" {
  count = var.certificate_amount

  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "tls_cert_request" "main" {
  count = var.certificate_amount

  private_key_pem = tls_private_key.main[count.index].private_key_pem

  subject {
    common_name  = "${random_string.certificate[count.index].result}.${var.certificate_domain}"
    organization = var.certificate_organization
  }
}

resource "tls_locally_signed_cert" "main" {
  count = var.certificate_amount

  cert_request_pem   = tls_cert_request.main[count.index].cert_request_pem
  ca_private_key_pem = tls_private_key.ca.private_key_pem
  ca_cert_pem        = tls_self_signed_cert.ca.cert_pem

  validity_period_hours = 24

  allowed_uses = [
    "key_encipherment",
    "digital_signature",
    "server_auth",
  ]
}

resource "kubernetes_secret_v1" "main" {
  count = var.certificate_amount

  metadata {
    name = "${random_string.certificate[count.index].result}-${var.certificate_name}"
    annotations = {
      "cert-manager.io/certificate-name" = "${random_string.certificate[count.index].result}-${var.certificate_name}"
    }
  }

  data = {
    "tls.crt" = "${tls_locally_signed_cert.main[count.index].cert_pem}${tls_self_signed_cert.ca.cert_pem}"
    "tls.key" = tls_private_key.main[count.index].private_key_pem
    "ca.crt"  = tls_self_signed_cert.ca.cert_pem
  }

  type = "kubernetes.io/tls"
}

# Helm
resource "helm_release" "prometheus" {
  name             = "prometheus"
  repository       = var.kube_prometheus_stack_repository
  chart            = "kube-prometheus-stack"
  namespace        = "monitoring"
  create_namespace = true
  version          = var.kube_prometheus_stack_version
  timeout          = 600

  # If these values are not set to 'false', the label 'release: prometheus' is required on the ServiceMonitor
  set = [
    {
      name  = "prometheus.prometheusSpec.serviceMonitorSelectorNilUsesHelmValues"
      value = "false"
    },
    {
      name  = "prometheus.prometheusSpec.podMonitorSelectorNilUsesHelmValues"
      value = "false"
    },
    {
      name  = "prometheus.prometheusSpec.ruleSelectorNilUsesHelmValues"
      value = "false"
    },
    {
      name  = "prometheus.prometheusSpec.probeSelectorNilUsesHelmValues"
      value = "false"
    },
    # Since Prometheus Operator v0.96.0 this gate adds a finalizer to Prometheus and Alertmanager that only the operator removes.
    # Helm deletes the operator in the same pass, so the uninstall would wait on that finalizer until it times out.
    {
      name  = "prometheusOperator.featureGates.StatusForConfigurationResources"
      value = "false"
    }
  ]
}

resource "helm_release" "cert-manager-key-vault-sync" {
  name             = "cert-manager-key-vault-sync"
  repository       = var.install_previous_release ? "oci://registry-1.docker.io/rdvansloten" : null
  chart            = var.install_previous_release ? "cert-manager-key-vault-sync-chart" : "../../charts/cert-manager-key-vault-sync-chart"
  version          = var.install_previous_release ? var.previous_chart_version : null
  namespace        = "cert-manager-key-vault-sync"
  create_namespace = true
  force_update     = true
  recreate_pods    = true

  depends_on = [
    helm_release.prometheus,
    docker_registry_image.main,
    tls_locally_signed_cert.main
  ]

  set = concat(var.install_previous_release ? [] : [
    {
      name  = "image.repository"
      value = var.docker_repository
    },
    {
      name  = "image.tag"
      value = "test-${random_string.main.result}"
    }
    ], [
    {
      name  = "azure.keyVaultName"
      value = azurerm_key_vault.main.name
    },
    {
      name  = "azure.workloadIdentity.clientId"
      value = azurerm_user_assigned_identity.main.client_id
    },
    {
      name  = "azure.workloadIdentity.subscriptionId"
      value = data.azurerm_client_config.current.subscription_id
    },
    {
      name  = "azure.workloadIdentity.tenantId"
      value = data.azurerm_client_config.current.tenant_id
    },
    {
      name  = "Dockerfile"
      value = local.docker_triggers.Dockerfile
    },
    {
      name  = "App"
      value = local.docker_triggers.App
    }
  ])
}

# Docker
resource "docker_image" "main" {
  name     = "${var.docker_registry}/${var.docker_repository}:test-${random_string.main.result}"
  triggers = local.docker_triggers

  build {
    context  = "../../"
    platform = "linux/amd64"
  }
}

resource "docker_registry_image" "main" {
  name     = docker_image.main.name
  triggers = local.docker_triggers
}

locals {
  docker_triggers = {
    Dockerfile = md5(file("../../Dockerfile"))
    App = join("", [
      md5(file("../../app/main.py")),
      md5(file("../../app/requirements.txt"))
    ])
  }
}