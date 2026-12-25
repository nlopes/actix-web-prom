# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog] and this project adheres to [Semantic Versioning].

  [Keep a Changelog]: http://keepachangelog.com/en/1.1.0/
  [Semantic Versioning]: http://semver.org/spec/v2.0.0.html

## Unreleased

### Breaking changes

The default request duration histogram changed from `http_requests_duration_seconds`
to `http_request_duration_seconds` to match the [Prometheus naming guide](https://prometheus.io/docs/practices/naming/).
Thanks to @albertogg for [#75](https://github.com/nlopes/actix-web-prom/pull/75).

See the [upgrade guide](UPGRADING.md#request-duration-histogram) to update
your queries or keep the old metric name.

### Added
- `PrometheusMetrics::handler()` returns a request handler that serves the metrics from a normal route. Inner middleware such as loggers and `Compress` then handles `/metrics` like any other route. `PrometheusMetricsBuilder::endpoint` still works. ([#5](https://github.com/nlopes/actix-web-prom/issues/5), [#39](https://github.com/nlopes/actix-web-prom/issues/39), [#88](https://github.com/nlopes/actix-web-prom/issues/88))

### Deprecated

Use `ActixMetricsConfiguration::http_request_duration_seconds_name` in place
of `http_requests_duration_seconds_name`.

### Changed
- `exclude_regex` no longer panics on invalid patterns; regex compilation is deferred to `build()` which returns the error via `Result`

### Fixed
- Regex constraints with braces no longer cause a warning on matched routes. For example, a successful request to `/y/{y:\d{4}}` now has the default label `endpoint="/y/{y}"` instead of `endpoint="/y/{y:\\d{4}}"`.
- When a scope and a resource reuse a name in `cardinality_keep_params`, the `endpoint` label now keeps each value in its original position. Named groups inside regex constraints do not supply parameter values.
- With `process` enabled, the middleware no longer scrapes the Prometheus default registry twice. Separate registries no longer expose unrelated global metrics.
- Requests for which an inner middleware returns an `Err` now appear in the metrics, with the status from `ResponseError::status_code()`. Error counts can increase after you upgrade. ([#91](https://github.com/nlopes/actix-web-prom/issues/91))
- The endpoint set with `PrometheusMetricsBuilder::endpoint` no longer sends the `Content-Encoding` header of the response it replaces. With `Compress` as an inner middleware, clients could receive plain text marked as gzip. ([#88](https://github.com/nlopes/actix-web-prom/issues/88))

## [0.10.0] - 2025-05-10

This is a fairly simple change, moving from `prometheus` 0.13 to 0.14. The reason I'm
bumping a minor version is because I expose `prometheus` types, namely `Registry`. Even
though I don't believe there are breaking changes, I'm playing it safe.

### Added
- bump `prometheus` to 0.14

  [0.10.0]: https://github.com/nlopes/actix-web-prom/releases/tag/v0.10.0


## [0.9.0] - 2024-09-27

### Added
- feat: add support for masking unmatched paths by @ranger-ross in https://github.com/nlopes/actix-web-prom/pull/84

  [0.9.0]: https://github.com/nlopes/actix-web-prom/releases/tag/v0.9.0


## [0.8.0] - 2024-02-10

### Added
- cargo feature process by @Alexey-N-Chernyshov in https://github.com/nlopes/actix-web-prom/pull/76
- metrics contain the http_version label . by @mstyura in https://github.com/nlopes/actix-web-prom/pull/74
- configurable path parameters cardinality by @lefuturiste in https://github.com/nlopes/actix-web-prom/pull/73
- Configurable metrics by @potkae in https://github.com/nlopes/actix-web-prom/pull/70

  [0.8.0]: https://github.com/nlopes/actix-web-prom/releases/tag/v0.8.0


## [0.7.0] - 2023-07-21

### Added
- feat: improve compatibility with anyhow by @ctron in https://github.com/nlopes/actix-web-prom/pull/67
- Add ability to exclude paths and statuses from metrics  by @riordanp in https://github.com/nlopes/actix-web-prom/pull/71
- Add ability to exclude paths from metrics by @kppullin in https://github.com/nlopes/actix-web-prom/pull/46

  [0.7.0]: https://github.com/nlopes/actix-web-prom/releases/tag/v0.7.0
