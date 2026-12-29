.PHONY: lint test rust-test stats charts docker-build docker-test

lint:
	ruff check pqtls tests scripts
	mypy pqtls scripts
	cargo fmt --manifest-path rust/Cargo.toml -- --check
	cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings

test:
	python3 -m unittest -v

rust-test:
	cargo test --manifest-path rust/Cargo.toml

stats:
	python3 -m pqtls.stats --wan results/linux-openssl-3.5.10-wan.json --matrix results/linux-openssl-3.5.10.json

charts:
	python3 -m pqtls.plot results/linux-openssl-3.5.10.json docs/ \
		--chains results/linux-openssl-3.5.10-chains.json \
		--wan results/linux-openssl-3.5.10-wan.json \
		--rustls results/linux-openssl-vs-rustls.json

docker-build:
	docker build -t pq-tls-lab .

docker-test: docker-build
	docker run --rm --entrypoint python3 pq-tls-lab -m unittest -v
