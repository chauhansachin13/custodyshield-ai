# CustodyShield AI — Azure Production Infrastructure (Terraform)
# Provisions Private VNet, Azure PostgreSQL Flexible Server (private + TLS),
# Key Vault, Log Analytics, and Azure Container Apps for AI Engine & Java Gateway.

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
}

variable "location" {
  type    = string
  default = "centralindia"
}

variable "environment" {
  type    = string
  default = "prod"
}

resource "azurerm_resource_group" "custody_rg" {
  name     = "rg-custodyshield-${var.environment}"
  location = var.location
}

resource "azurerm_virtual_network" "custody_vnet" {
  name                = "vnet-custodyshield-${var.environment}"
  location            = azurerm_resource_group.custody_rg.location
  resource_group_name = azurerm_resource_group.custody_rg.name
  address_space       = ["10.50.0.0/16"]
}

resource "azurerm_subnet" "app_subnet" {
  name                 = "snet-container-apps"
  resource_group_name  = azurerm_resource_group.custody_rg.name
  virtual_network_name = azurerm_virtual_network.custody_vnet.name
  address_prefixes     = ["10.50.1.0/23"]
}

resource "azurerm_subnet" "db_subnet" {
  name                 = "snet-postgres-private"
  resource_group_name  = azurerm_resource_group.custody_rg.name
  virtual_network_name = azurerm_virtual_network.custody_vnet.name
  address_prefixes     = ["10.50.4.0/24"]
}

resource "azurerm_postgresql_flexible_server" "custody_pg" {
  name                          = "pg-custodyshield-${var.environment}"
  resource_group_name           = azurerm_resource_group.custody_rg.name
  location                      = azurerm_resource_group.custody_rg.location
  version                       = "16"
  delegated_subnet_id           = azurerm_subnet.db_subnet.id
  public_network_access_enabled = false
  zone                          = "1"
  sku_name                      = "GP_Standard_D2ds_v4"
  storage_mb                    = 65536
  backup_retention_days         = 14
}

resource "azurerm_log_analytics_workspace" "custody_logs" {
  name                = "law-custodyshield-${var.environment}"
  location            = azurerm_resource_group.custody_rg.location
  resource_group_name = azurerm_resource_group.custody_rg.name
  sku                 = "PerGB2018"
  retention_in_days   = 90
}

resource "azurerm_container_app_environment" "custody_cae" {
  name                       = "cae-custodyshield-${var.environment}"
  location                   = azurerm_resource_group.custody_rg.location
  resource_group_name        = azurerm_resource_group.custody_rg.name
  infrastructure_subnet_id   = azurerm_subnet.app_subnet.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.custody_logs.id
}
