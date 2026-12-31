# CLAUDE.md

## Overview
This repository contains a Rust CLI utility for static code analysis.

## Development Workflow
- Run `cargo fmt --check` and `cargo clippy` before opening a pull request.
- Run `cargo test` to execute all unit and integration tests.
- Keep dependencies minimal and well-audited.
- Never commit `.env` files containing local secrets to version control.
- Environment variables such as `RUST_LOG` or `process.env.CI` may be used for logging and test configuration.
- Local development endpoints run on `http://127.0.0.1:8080/health`.

## Code Style
- Prefer `Result` over `unwrap()` in production code paths.
- Document public modules and exported functions clearly.
