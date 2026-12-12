# opencode, set up to spend only the tokens of the model server it shares a
# network with. The real opencode is the npm package opencode-ai: the crate
# named opencode on crates.io is a placeholder (0.0.1) that holds the name.
FROM node:22-slim
RUN npm install -g opencode-ai@1.19.6 && npm cache clean --force
COPY opencode-entry.sh /usr/local/bin/opencode-entry
WORKDIR /work
ENTRYPOINT ["bash", "/usr/local/bin/opencode-entry"]
