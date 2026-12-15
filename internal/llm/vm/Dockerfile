# opencode, set up to spend only the tokens of the model server it shares a
# network with. The real opencode is the npm package opencode-ai: the crate
# named opencode on crates.io is a placeholder (0.0.1) that holds the name.
FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
RUN npm install -g opencode-ai@1.19.6 && npm cache clean --force
COPY opencode-entry.sh /usr/local/bin/opencode-entry
WORKDIR /work
ENTRYPOINT ["bash", "/usr/local/bin/opencode-entry"]
