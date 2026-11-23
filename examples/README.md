# Examples

- [`walkthrough.sh`](walkthrough.sh) is a complete tour in a throwaway sandbox: install, a new project, cross-agent
  knowledge sharing, an unauthorised agent being refused, protection with test verification,
  reveal, backup and verify. Run it with `sh examples/walkthrough.sh`.
- [`mcp-client-config.json`](mcp-client-config.json) is a generic MCP client configuration. Replace `my-agent` and
  authorise it with `agentvault authorize my-agent --projects <project>`.
- [`ci-protected-build.yml`](ci-protected-build.yml) is a release-pipeline step that publishes a protected build,
  never the repository.
