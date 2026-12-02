# Sandbox image for kotaro: tools for analysis plus the egress proxy binary.
# Build with `kotaro sandbox build` (or: docker build -t kotaro-sandbox -f docker/sandbox.Dockerfile .)

FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p kotaro-egress

FROM debian:stable-slim
ARG TARGETARCH
# Pin these for reproducible builds; `stable` follows Foundry's release channel.
ARG FOUNDRY_VERSION=stable
ARG SLITHER_VERSION=
ARG SOLC_VERSIONS="0.8.20 0.8.24 0.8.28"
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl dnsutils git jq python3 python3-pip python3-venv procps xxd \
 && rm -rf /var/lib/apt/lists/*

# Foundry (forge, cast, anvil, chisel) for Solidity and on-chain work.
RUN curl -fsSL "https://github.com/foundry-rs/foundry/releases/download/${FOUNDRY_VERSION}/foundry_${FOUNDRY_VERSION}_linux_${TARGETARCH}.tar.gz" \
    | tar -xz -C /usr/local/bin \
 && forge --version && cast --version

# solc comes from Foundry's own installer (svm), which has arm64 builds; solc-select only has
# x86_64 binaries. A few versions are fetched at build time into /opt/home/.svm so that analysis
# works offline. The container's root is read-only, so HOME points at this directory; anything
# that wants to write under HOME (forge's RPC cache) is told to use /tmp instead.
ENV HOME=/opt/home
RUN mkdir -p $HOME/w/src && cd $HOME/w \
 && printf 'contract C {}\n' > src/C.sol \
 && for v in $SOLC_VERSIONS; do forge build --use "$v" --root $HOME/w >/dev/null || exit 1; done \
 && latest=$(echo $SOLC_VERSIONS | awk '{print $NF}') \
 && ln -s "$(ls $HOME/.svm/$latest/solc-*)" /usr/local/bin/solc \
 && rm -rf $HOME/w $HOME/.foundry \
 && chmod -R a+rX $HOME \
 && solc --version

# Slither in its own venv. For Foundry projects it builds through forge, otherwise through the
# `solc` above; other versions can be passed with --solc /opt/home/.svm/<version>/solc-<version>.
ENV VENV=/opt/venv
RUN python3 -m venv $VENV \
 && $VENV/bin/pip install --no-cache-dir "slither-analyzer${SLITHER_VERSION:+==$SLITHER_VERSION}" \
 && $VENV/bin/slither --version
# slither pulls in solc-select, whose `solc` shim would shadow the real one, so the venv goes last.
ENV PATH=$PATH:$VENV/bin
ENV XDG_CACHE_HOME=/tmp FOUNDRY_DISABLE_NIGHTLY_WARNING=1

COPY --from=build /src/target/release/kotaro-egress /usr/local/bin/kotaro-egress
# Non-root by default; the run command also passes --user.
RUN useradd -m -u 1000 sandbox
USER 1000:1000
WORKDIR /work
