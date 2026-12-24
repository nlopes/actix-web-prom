# Upgrading actix-web-prom

## From 0.10 to 0.11

### Request duration histogram

The default histogram name changes from `http_requests_duration_seconds` to
`http_request_duration_seconds` to match the [Prometheus naming guide](https://prometheus.io/docs/practices/naming/).
The `http_requests_total` counter name, label names and bucket boundaries stay the same.

If you set a **custom name**, replace `http_requests_duration_seconds_name` with
`http_request_duration_seconds_name` and keep the same argument. The old method
still works but is deprecated. You don't need to change your queries.

#### Use the new default

If you use the default name, you don't need to change your Rust code.
Update the metric names in dashboards, alerts and recording rules. Keep your
namespace prefix. The table uses `api` as an example.

| 0.10 | 0.11 |
| --- | --- |
| `api_http_requests_duration_seconds_bucket` | `api_http_request_duration_seconds_bucket` |
| `api_http_requests_duration_seconds_sum` | `api_http_request_duration_seconds_sum` |
| `api_http_requests_duration_seconds_count` | `api_http_request_duration_seconds_count` |

During a rolling upgrade, queries that use only one name miss requests from
instances that use the other name.

#### Keep the old name

To keep existing queries working across the upgrade, pass the old name to
the new setter in 0.11. The builder adds the namespace prefix.

```rust
use actix_web_prom::{ActixMetricsConfiguration, PrometheusMetricsBuilder};

let prometheus = PrometheusMetricsBuilder::new("api")
    .endpoint("/metrics")
    .metrics_configuration(
        ActixMetricsConfiguration::default()
            .http_request_duration_seconds_name("http_requests_duration_seconds"),
    )
    .build()
    .unwrap();
```

If you already have an `ActixMetricsConfiguration`, call the setter on that
configuration to keep your other settings.

Send a request to your application, then check `/metrics`. With this configuration
you should still see `api_http_requests_duration_seconds_count`.

### Route parameters with regex constraints

If a regex contains braces, check your `endpoint` filters in queries and exclusions.
For example, a successful request to `/y/2025` on the route `/y/{y:\d{4}}` now
has the default label `endpoint="/y/{y}"`. If you keep `y` in
`cardinality_keep_params`, the label is `endpoint="/y/2025"`.
Responses with status 404 or 405 still use the original route pattern.

### Process metrics

If you enable `process`, the middleware now reads only the registry you configure
and adds any missing process metrics on Linux. If you also need metrics that you
registered globally, pass `.registry(prometheus::default_registry().clone())` to
the builder or register those metrics with your own registry.

### Metrics route

You don't need to change anything if `.endpoint("/metrics")` works for you.

If you use a default service, or inner middleware such as `Logger` or `Compress`, you can
now serve the metrics from a normal route. Remove `.endpoint("/metrics")` from the builder
and register the handler:

```rust
use actix_web::{App, web};
use actix_web_prom::PrometheusMetricsBuilder;

let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();
let app = App::new()
    .route("/metrics", web::get().to(prometheus.handler()))
    .wrap(prometheus);
```

Inner middleware now applies to `/metrics`. If it requires authentication, your Prometheus
server must send credentials.
