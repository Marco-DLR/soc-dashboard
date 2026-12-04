# Public CA certificates for Sentinel

Place only public CA certificates/bundles required by Wazuh API and Indexer here. The directory is mounted read-only at `/run/sentinel-ca` in the API container. Configure `WAZUH_API_CA_BUNDLE` and `WAZUH_INDEXER_CA_BUNDLE` to the corresponding container paths.

Never store private keys, passwords, tokens, or certificates containing private key material here. Certificate files are ignored by Git; this README is the only tracked file in this directory.
