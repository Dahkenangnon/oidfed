using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "relay", worker = (modules = [(name = "relay", esModule = embed "../dist/_worker.js")], compatibilityDate = "2026-11-19", globalOutbound = "internet")),
    (name = "internet", network = (allow = ["public"], tlsOptions = (trustBrowserCas = true)))
  ],
  sockets = [(name = "http", address = "127.0.0.1:8793", http = (), service = "relay")]
);
