# Top-level Makefile for pg_log_streamer.
#
# This project is a Rust/pgrx extension, so it cannot use PGXS directly
# (PGXS drives a C compile against pg_config's cflags). Instead, this
# Makefile mirrors the familiar PGXS surface -- `make`, `make install`,
# `make clean`, `make installcheck` -- and delegates the real work to
# `cargo pgrx` under the hood. `pg_config` still provides the environment:
# it picks the target cluster and, by major version, the pgrx feature flag.
#
# Build/install split (this is why we use `cargo pgrx package`, not
# `cargo pgrx install`):
#   - `make`         compiles AND stages installable artifacts under
#                    target/release/$(EXTENSION)-pg$(PG_MAJOR)/ -- runs as the
#                    invoking user, no privileges needed.
#   - `make install` ONLY copies those staged files into the cluster's
#                    directories. It runs no cargo, so it is safe under sudo.
# This mirrors PGXS semantics (compile in `make`, copy in `make install`) and
# avoids the trap of `sudo cargo pgrx install`: sudo resets $HOME, so the Rust
# toolchain (~/.cargo, ~/.rustup) and pgrx config (~/.pgrx) disappear and the
# build breaks. Keeping the privileged step copy-only sidesteps that entirely.
#
# Usage:
#   make                         # build receiver + stage extension (release)
#   sudo make install            # copy staged extension into $(PG_CONFIG)'s cluster
#   sudo make install-receiver   # install the standalone QUIC receiver
#   make installcheck            # run pgrx test suite against the matched PG
#   make clean                   # cargo clean
#   PG_CONFIG=/opt/pg16/bin/pg_config make && sudo PG_CONFIG=/opt/pg16/bin/pg_config make install
#   DESTDIR=/tmp/stage make install   # dry-run the copy into a fake root (no sudo)

# ---- Configuration ----------------------------------------------------------

PG_CONFIG ?= pg_config
CARGO     ?= cargo
PROFILE   ?= release

# Install helpers. These honour DESTDIR (the packager staging root) so the
# same targets work for direct installs and for building OS packages.
INSTALL         ?= install
INSTALL_DATA    ?= $(INSTALL) -m 0644
INSTALL_PROGRAM ?= $(INSTALL) -m 0755

# Derive the PG major version from pg_config and map it to the pgrx feature
# flag. pgrx requires *exactly one* pgNN feature; the crate's default is
# pg18, so for any other target we must also pass --no-default-features.
#
# The sed strips everything from the first non-digit, so "PostgreSQL 18.3",
# "18beta1", and "18devel" all reduce to "18". A plain `cut -d. -f1` would
# leave "18beta1" intact and then select a non-existent pg18beta1 feature.
#
# stderr is discarded because these run at parse time on *every* invocation,
# including the docker-* targets, which must work on a machine that has no
# PostgreSQL installed at all. Without the redirect those machines get five
# "pg_config: command not found" lines before any target runs.
PG_VERSION_FULL := $(shell $(PG_CONFIG) --version 2>/dev/null)
PG_MAJOR        := $(shell $(PG_CONFIG) --version 2>/dev/null | awk '{print $$2}' | sed 's/[^0-9].*//')
PG_FEATURE      := pg$(PG_MAJOR)

# Feature selection. We always pin a single pgNN feature and disable defaults
# so that `PG_CONFIG` fully determines the target major version.
PGRX_FEATURE_FLAGS := --features $(PG_FEATURE) --no-default-features

# Cargo profile flag, used only by the quick compile-check (`extension`) and
# the receiver build. The staged extension is always built in release by
# `cargo pgrx package`, so STAGEDIR below is fixed at target/release.
ifeq ($(PROFILE),release)
CARGO_PROFILE_FLAG := --release
else
CARGO_PROFILE_FLAG :=
endif

# Paths reported by pg_config -- the destinations for installed files.
PKGLIBDIR := $(shell $(PG_CONFIG) --pkglibdir 2>/dev/null)
SHAREDIR  := $(shell $(PG_CONFIG) --sharedir 2>/dev/null)
BINDIR    := $(shell $(PG_CONFIG) --bindir 2>/dev/null)

EXTENSION := pg_log_streamer
RECEIVER  := pg_log_receiver

# Where `cargo pgrx package` stages the artifacts: a DESTDIR-style tree that
# mirrors the absolute install paths under a per-version directory. We read
# the control/SQL/module back out of here in `install-extension`.
STAGEDIR  := target/release/$(EXTENSION)-pg$(PG_MAJOR)

# ---- Sanity checks ----------------------------------------------------------

# Goals that need no PostgreSQL. The receiver has no PG dependency, and the
# whole point of the container is that you can run a log sink without a PG
# install -- so the check below must not fire for them. Without this guard,
# `make docker-build` on a PG-less machine dies at parse time with
# "Unsupported PostgreSQL major version ''", which explains nothing.
#
# `clean` and `receiver` are in the list for the same reason: they are plain
# cargo invocations with no $(PGRX_FEATURE_FLAGS) and no pg_config-derived
# paths. `make clean` in particular is the first thing anyone runs on a
# machine with a broken or absent toolchain, so it must not be the thing that
# refuses to run. `install-receiver` stays out -- it needs $(BINDIR).
PG_INDEPENDENT_GOALS := docker-build docker-run docker-smoke docker-clean \
                        receiver clean help

# The extension supports PG 14..18 (see Cargo.toml features). Fail loudly for
# anything else now rather than emitting a confusing cargo error later.
#
# 19 is accepted so a PostgreSQL 19 beta can be built and tried; it is tested
# in CI but non-blocking there, and is not a supported target until 19.0.
#
# $(or $(MAKECMDGOALS),all) treats a bare `make` as the default goal, which is
# PG-dependent -- so an empty goal list still gets checked.
SUPPORTED_MAJORS := 14 15 16 17 18 19
ifneq ($(filter-out $(PG_INDEPENDENT_GOALS),$(or $(MAKECMDGOALS),all)),)
ifeq ($(filter $(PG_MAJOR),$(SUPPORTED_MAJORS)),)
$(error Unsupported PostgreSQL major version '$(PG_MAJOR)' from $(PG_CONFIG); supported: $(SUPPORTED_MAJORS))
endif
endif

# ---- Targets ----------------------------------------------------------------

.PHONY: all extension package receiver install install-extension install-receiver \
        installcheck clean uninstall help \
        docker-build docker-run docker-smoke docker-clean

all: package receiver

# Quick compile-only check of the extension cdylib. This does NOT stage
# installable artifacts (no control file, no generated SQL) -- use `package`
# (or plain `make`) for anything you intend to install. Handy for a fast
# "does it still build" against a chosen PROFILE.
extension:
	$(CARGO) build $(CARGO_PROFILE_FLAG) \
		--package $(EXTENSION) \
		$(PGRX_FEATURE_FLAGS)

# Build the extension in release and stage it into $(STAGEDIR). This produces
# the control file (with @CARGO_VERSION@ substituted), the generated
# $(EXTENSION)--<version>.sql, and the loadable module. Runs as the invoking
# user; needs no privileges because it only writes under target/.
package:
	$(CARGO) pgrx package \
		--package $(EXTENSION) \
		--pg-config $(PG_CONFIG) \
		$(PGRX_FEATURE_FLAGS)

receiver:
	$(CARGO) build $(CARGO_PROFILE_FLAG) --package $(RECEIVER)

# `install` installs only the extension, matching PGXS semantics where
# `make install` drops module/control/sql into the cluster's directories.
# The receiver is intentionally *not* installed here; use
# `make install-receiver` for that.
install: install-extension

# Copy the staged extension files into the cluster. This is the only step
# that may need root (the prefix is typically root-owned), and it runs no
# cargo -- so `sudo make install` is safe. DESTDIR is honoured for packaging
# and for dry-runs into a throwaway root.
#
# The module suffix is platform-dependent (.so on Linux, .dylib on macOS),
# so we copy whatever single $(EXTENSION).* module pgrx staged rather than
# hard-coding it.
install-extension:
	@test -d "$(STAGEDIR)" || { \
		echo "error: '$(STAGEDIR)' not found."; \
		echo "Run 'make' (as your user) to build and stage before installing."; \
		exit 1; }
	@echo "Installing $(EXTENSION) into:"
	@echo "  pkglibdir = $(DESTDIR)$(PKGLIBDIR)"
	@echo "  sharedir  = $(DESTDIR)$(SHAREDIR)/extension"
	$(INSTALL) -d "$(DESTDIR)$(PKGLIBDIR)" "$(DESTDIR)$(SHAREDIR)/extension"
	$(INSTALL_PROGRAM) "$(STAGEDIR)$(PKGLIBDIR)"/$(EXTENSION).* "$(DESTDIR)$(PKGLIBDIR)/"
	$(INSTALL_DATA) "$(STAGEDIR)$(SHAREDIR)/extension/$(EXTENSION).control" "$(DESTDIR)$(SHAREDIR)/extension/"
	$(INSTALL_DATA) "$(STAGEDIR)$(SHAREDIR)/extension/$(EXTENSION)"--*.sql "$(DESTDIR)$(SHAREDIR)/extension/"

# Install the standalone receiver binary next to other PG binaries. This is
# convenience packaging only -- the receiver does not link against PG and can
# live anywhere on the host; $(BINDIR) is just a predictable default.
install-receiver: receiver
	@echo "Installing $(RECEIVER) -> $(DESTDIR)$(BINDIR)"
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)"
	$(INSTALL_PROGRAM) target/$(PROFILE)/$(RECEIVER) "$(DESTDIR)$(BINDIR)/$(RECEIVER)"

# `installcheck` in PGXS runs pg_regress against an existing cluster. pgrx has
# its own test harness that spins up a temporary cluster for the requested
# major, so we forward to it. Passing the pgNN version positionally is all that
# is needed: `cargo pgrx test` maps it to the matching feature, turns on
# --no-default-features (dropping the crate default pg18), and adds the pg_test
# feature automatically -- so explicit --features flags would be redundant.
# This mirrors CI's `cargo pgrx test ${matrix.pg_version}` invocation. Note it
# does NOT exercise the installed copy -- it builds and tests in-tree against a
# throwaway data directory under ~/.pgrx.
installcheck:
	$(CARGO) pgrx test --package $(EXTENSION) $(PG_FEATURE)

clean:
	$(CARGO) clean

# Best-effort uninstall: pgrx has no `uninstall` subcommand, so we remove the
# files it would have written. Kept conservative -- only files owned by this
# extension, both module suffixes, and DESTDIR-aware to match `install`.
uninstall:
	@echo "Removing $(EXTENSION) from $(DESTDIR)$(PKGLIBDIR) and $(DESTDIR)$(SHAREDIR)/extension"
	rm -f "$(DESTDIR)$(PKGLIBDIR)/$(EXTENSION).so"
	rm -f "$(DESTDIR)$(PKGLIBDIR)/$(EXTENSION).dylib"
	rm -f "$(DESTDIR)$(SHAREDIR)/extension/$(EXTENSION).control"
	rm -f "$(DESTDIR)$(SHAREDIR)/extension/$(EXTENSION)"--*.sql

# ---- Container targets (optional) -------------------------------------------
#
# Wholly optional: no other target depends on Docker, and these depend on
# nothing else here. The image builds and runs on a machine with no
# PostgreSQL, which is the point -- see PG_INDEPENDENT_GOALS above for how the
# pg_config sanity check is kept out of their way. (The pg_config *probes* at
# the top of this file still run at parse time on every invocation; their
# results are simply unused here, and their stderr is discarded.)

DOCKER       ?= docker
DOCKER_IMAGE ?= pg_log_streamer/pg_log_receiver:dev
DOCKER_PORT  ?= 4433

# tests/docker-smoke.sh builds under its own tag so a smoke run never
# overwrites the image `docker-run` is about to start.
DOCKER_SMOKE_IMAGE ?= pg_log_streamer/pg_log_receiver:smoke

# Context is the repo root, not docker/: the Dockerfile copies the whole
# Cargo workspace because Cargo needs every member's manifest to resolve it.
docker-build:
	$(DOCKER) build -f docker/Dockerfile -t $(DOCKER_IMAGE) .

# The /udp suffix is mandatory -- QUIC is UDP, and a TCP publication leaves
# the receiver bound and logging normally while dropping every packet.
#
# --init is not cosmetic: the receiver installs no SIGTERM handler, and the
# kernel discards default-disposition signals sent to a PID-namespace init, so
# without a real init process Ctrl-C/docker stop waits out the full 10s grace
# period before SIGKILL.
docker-run: docker-build
	$(DOCKER) run --rm -it --init -p $(DOCKER_PORT):4433/udp \
		-e RECEIVER_FORMAT=text $(DOCKER_IMAGE)

docker-smoke:
	./tests/docker-smoke.sh

docker-clean:
	-$(DOCKER) rmi $(DOCKER_IMAGE) $(DOCKER_SMOKE_IMAGE)

help:
	@echo "pg_log_streamer Makefile targets:"
	@echo "  all (default)     build receiver + stage extension (cargo pgrx package)"
	@echo "  package           build+stage the extension under $(STAGEDIR)"
	@echo "  extension         quick compile-only check of the extension cdylib"
	@echo "  receiver          build only the standalone QUIC receiver"
	@echo "  install           copy staged extension into the cluster (run via sudo)"
	@echo "  install-receiver  install the receiver binary into \$$(pg_config --bindir)"
	@echo "  installcheck      run pgrx test suite (ephemeral cluster)"
	@echo "  uninstall         remove installed extension files"
	@echo "  clean             cargo clean"
	@echo ""
	@echo "Optional container targets (need docker, but no PostgreSQL):"
	@echo "  docker-build      build the receiver image ($(DOCKER_IMAGE))"
	@echo "  docker-run        build and run the receiver on udp/$(DOCKER_PORT)"
	@echo "  docker-smoke      run tests/docker-smoke.sh against a fresh image"
	@echo "  docker-clean      remove the built images (:dev and :smoke)"
	@echo ""
	@echo "Typical flow:  make  &&  sudo make install"
	@echo ""
	@echo "Variables:"
	@echo "  PG_CONFIG=$(PG_CONFIG)    (detected: $(PG_VERSION_FULL))"
	@echo "  PG_MAJOR=$(PG_MAJOR)  PG_FEATURE=$(PG_FEATURE)"
	@echo "  PROFILE=$(PROFILE)"
	@echo "  DESTDIR=$(DESTDIR)"
