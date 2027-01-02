# Shortcuts. Each target is one or two plain commands you can also run by hand.
.PHONY: help build console test standards e2e story console-check dark-check signin-check exchange-check idjag-check connect-check vendor-check screenshots brand demo lint site

help:
	@echo "make demo        run the gateway with a sample API and sample data, and print how to sign in"
	@echo "make e2e         run the end-to-end test against a local gateway and the sample API"
	@echo "make story       play the demo from a fresh start: the sample agent, an approval and a pause"
	@echo "make console-check   walk through the console in a browser, from a phone to a desktop, and by keyboard"
	@echo "make dark-check      measure the contrast of every text in the console, in light and in dark"
	@echo "make signin-check    sign in to the console through Keycloak in a browser (needs Docker)"
	@echo "make exchange-check  two Keycloak users call one tool and the API sees each as themselves (needs Docker)"
	@echo "make idjag-check     Keycloak 26.7 gives a token for an identity assertion (ID-JAG) and the gateway takes it (needs Docker)"
	@echo "make connect-check   a person connects their own account at an API through Keycloak, in a browser (needs Docker)"
	@echo "make vendor-check    each person signs in at an MCP server built with the official SDK, with Keycloak as its sign-in (needs Docker)"
	@echo "make test        run the unit and integration tests"
	@echo "make standards   run the test vectors of both standards against both implementations"
	@echo "make build       build the console and a release binary"
	@echo "make lint        formatting, clippy and the licences of dependencies, as CI runs them"
	@echo "make site        build and check the page that checks an API definition in a browser (target/site)"

console:
	cd console && npm ci && npm run build

build: console
	cargo build --release --locked

test:
	cargo test --workspace --locked

standards:
	python3 standards/reference/effects.py standards/vectors/effects.json
	python3 standards/reference/digest.py
	cargo test -p kronborg-compiler --test standards --locked

e2e:
	scripts/local.sh e2e

# What a first visitor does after `make demo`: scripts/demo_agent.py, an approval in the inbox, and a pause.
story:
	scripts/local.sh story

# The console in a browser, on a phone and a desktop size and by keyboard. Build the console first.
console-check:
	scripts/local.sh console

# Measures the contrast of every text of the console against its background, in light and in dark, and
# leaves a sheet of pictures of every page in both in target/dark-check. Build the console first.
dark-check:
	scripts/local.sh dark

signin-check:
	scripts/signin_check.sh

# Token exchange against a real identity provider: Keycloak with the example realm, in Docker.
exchange-check:
	scripts/exchange_check.sh

# Enterprise-Managed Authorization: an identity provider's assertion becomes an access token at Keycloak 26.7, and the gateway takes it.
idjag-check:
	scripts/idjag_check.sh

# A person connects their own account at an API: Keycloak as the company's provider and as the API's sign-in, in a browser.
connect-check:
	scripts/connect_check.sh

# Each person signs in at an MCP server that Kronborg did not write: built with the official MCP Python SDK, with Keycloak as its sign-in.
vendor-check:
	scripts/vendor_check.sh

# Takes the pictures in docs/images again, from the sample data and the demo's story. Build the console first.
screenshots:
	scripts/local.sh shots

# Draws the banner of the README and the picture for link cards from their sources in docs/brand.
brand:
	node scripts/brand.mjs

demo:
	scripts/local.sh demo

lint:
	cargo fmt --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	python3 scripts/licences.py

site:
	scripts/site.sh
	node scripts/site_check.mjs
