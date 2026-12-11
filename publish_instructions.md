# Publishing to crates.io

1. Raise the version of every crate, and of the requirements in the root `[workspace.dependencies]`,
   in a pull request, and merge it.
2. Run the `Publish to crates.io` workflow on `master` with `dry_run`: it builds every crate from its
   package and uploads nothing.
3. Run it again without `dry_run`. If it stops halfway, run it once more: it publishes the rest.

`.github/workflows/publish_crates.yml` says what it checks and how crates.io limits new names.
