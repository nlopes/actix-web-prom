/*!
Prometheus instrumentation for [actix-web](https://github.com/actix/actix-web). This middleware is heavily influenced by the work in [sd2k/rocket_prometheus](https://github.com/sd2k/rocket_prometheus). We track the same default metrics and allow for adding user defined metrics.

By default two metrics are tracked (this assumes the namespace `actix_web_prom`):

  - `actix_web_prom_http_requests_total` (labels: endpoint, method, status): the total number
    of HTTP requests handled by the actix `HttpServer`.

  - `actix_web_prom_http_request_duration_seconds` (labels: endpoint, method, status): the
    request duration for all HTTP requests handled by the actix `HttpServer`.

Both metrics include requests for which an inner middleware returns an `Err`. The `status`
label is the error's `ResponseError::status_code()`. If your error type overrides
`error_response()`, override `status_code()` to return the same status.

See the [upgrade guide](https://github.com/nlopes/actix-web-prom/blob/main/UPGRADING.md) for changes between releases.

# Usage

Add the middleware to your project with Cargo.

```sh
cargo add actix-web-prom
```

You then instantiate the prometheus middleware and pass it to `.wrap()`:

```rust
use std::collections::HashMap;

use actix_web::{web, App, HttpResponse, HttpServer};
use actix_web_prom::{PrometheusMetrics, PrometheusMetricsBuilder};

async fn health() -> HttpResponse {
    HttpResponse::Ok().finish()
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let mut labels = HashMap::new();
    labels.insert("label1".to_string(), "value1".to_string());
    let prometheus = PrometheusMetricsBuilder::new("api")
        .endpoint("/metrics")
        .const_labels(labels)
        .build()
        .unwrap();

# if false {
        HttpServer::new(move || {
            App::new()
                .wrap(prometheus.clone())
                .service(web::resource("/health").to(health))
        })
        .bind("127.0.0.1:8080")?
        .run()
        .await?;
# }
    Ok(())
}
```

Using the above as an example, a few things are worth mentioning:
 - `api` is the metrics namespace
 - `/metrics` will be auto exposed (GET requests only) with Content-Type header `content-type: text/plain; version=0.0.4; charset=utf-8`
 - `Some(labels)` is used to add fixed labels to the metrics; `None` can be passed instead
   if no additional labels are necessary.


A call to the /metrics endpoint will expose your metrics:

```shell
$ curl http://localhost:8080/metrics
# HELP api_http_request_duration_seconds HTTP request duration in seconds for all requests
# TYPE api_http_request_duration_seconds histogram
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="0.005"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="0.01"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="0.025"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="0.05"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="0.1"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="0.25"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="0.5"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="1"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="2.5"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="5"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="10"} 1
api_http_request_duration_seconds_bucket{endpoint="/metrics",label1="value1",method="GET",status="200",le="+Inf"} 1
api_http_request_duration_seconds_sum{endpoint="/metrics",label1="value1",method="GET",status="200"} 0.00003
api_http_request_duration_seconds_count{endpoint="/metrics",label1="value1",method="GET",status="200"} 1
# HELP api_http_requests_total Total number of HTTP requests
# TYPE api_http_requests_total counter
api_http_requests_total{endpoint="/metrics",label1="value1",method="GET",status="200"} 1
```

## Serving metrics from a route

With `.endpoint()`, the middleware replaces the response of the inner service. Inner
middleware such as a logger sees the original response, which is usually a `404`.

To serve the metrics from a normal route instead, leave out `.endpoint()` and register
`PrometheusMetrics::handler()`:

```rust,no_run
use actix_web::{App, HttpServer, web};
use actix_web_prom::PrometheusMetricsBuilder;

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();

    HttpServer::new(move || {
        App::new()
            .route("/metrics", web::get().to(prometheus.handler()))
            .wrap(prometheus.clone())
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

Middleware, guards and scopes then apply to `/metrics` as they do to any other route. You
can also register the handler on a different `HttpServer`, for example on a private port.

## Features

On Linux, the `process` feature adds the [default process metrics](https://prometheus.io/docs/instrumenting/writing_clientlibs/#process-metrics)
that your registry does not already provide. To include other metrics from the Prometheus
default registry, pass `.registry(prometheus::default_registry().clone())` to the builder.

```shell
# HELP process_cpu_seconds_total Total user and system CPU time spent in seconds.
# TYPE process_cpu_seconds_total counter
process_cpu_seconds_total 0.22
# HELP process_max_fds Maximum number of open file descriptors.
# TYPE process_max_fds gauge
process_max_fds 1048576
# HELP process_open_fds Number of open file descriptors.
# TYPE process_open_fds gauge
process_open_fds 78
# HELP process_resident_memory_bytes Resident memory size in bytes.
# TYPE process_resident_memory_bytes gauge
process_resident_memory_bytes 17526784
# HELP process_start_time_seconds Start time of the process since unix epoch in seconds.
# TYPE process_start_time_seconds gauge
process_start_time_seconds 1628105774.92
# HELP process_virtual_memory_bytes Virtual memory size in bytes.
# TYPE process_virtual_memory_bytes gauge
process_virtual_memory_bytes 1893163008
```

## Custom metrics

You instantiate `PrometheusMetrics` and then use its `.registry` to register your custom
metric (in this case, we use a `IntCounterVec`).

Then you can pass this counter through `.data()` to have it available within the resource
responder.

```rust
use actix_web::{web, App, HttpResponse, HttpServer};
use actix_web_prom::{PrometheusMetrics, PrometheusMetricsBuilder};
use prometheus::{opts, IntCounterVec};

async fn health(counter: web::Data<IntCounterVec>) -> HttpResponse {
    counter.with_label_values(&["endpoint", "method", "status"]).inc();
    HttpResponse::Ok().finish()
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let prometheus = PrometheusMetricsBuilder::new("api")
        .endpoint("/metrics")
        .build()
        .unwrap();

    let counter_opts = opts!("counter", "some random counter").namespace("api");
    let counter = IntCounterVec::new(counter_opts, &["endpoint", "method", "status"]).unwrap();
    prometheus
        .registry
        .register(Box::new(counter.clone()))
        .unwrap();

# if false {
        HttpServer::new(move || {
            App::new()
                .wrap(prometheus.clone())
                .data(counter.clone())
                .service(web::resource("/health").to(health))
        })
        .bind("127.0.0.1:8080")?
        .run()
        .await?;
# }
    Ok(())
}
```

## Custom `Registry`

Some apps might have more than one `actix_web::HttpServer`.
If that's the case, you might want to use your own registry:

```rust
use actix_web::{web, App, HttpResponse, HttpServer};
use actix_web_prom::{PrometheusMetrics, PrometheusMetricsBuilder};
use actix_web::rt::System;
use prometheus::Registry;
use std::thread;

async fn public_handler() -> HttpResponse {
    HttpResponse::Ok().body("Everyone can see it!")
}

async fn private_handler() -> HttpResponse {
    HttpResponse::Ok().body("This can be hidden behind a firewall")
}

fn main() -> std::io::Result<()> {
    let shared_registry = Registry::new();

    let private_metrics = PrometheusMetricsBuilder::new("private_api")
        .registry(shared_registry.clone())
        .endpoint("/metrics")
        .build()
        // It is safe to unwrap when __no other app has the same namespace__
        .unwrap();

    let public_metrics = PrometheusMetricsBuilder::new("public_api")
        .registry(shared_registry.clone())
        // Metrics should not be available from the outside
        // so no endpoint is registered
        .build()
        .unwrap();

# if false {
    let private_thread = thread::spawn(move || {
        let mut sys = System::new();
        let srv = HttpServer::new(move || {
            App::new()
                .wrap(private_metrics.clone())
                .service(web::resource("/test").to(private_handler))
        })
        .bind("127.0.0.1:8081")
        .unwrap()
        .run();
        sys.block_on(srv).unwrap();
    });

    let public_thread = thread::spawn(|| {
        let mut sys = System::new();
        let srv = HttpServer::new(move || {
            App::new()
                .wrap(public_metrics.clone())
                .service(web::resource("/test").to(public_handler))
        })
        .bind("127.0.0.1:8082")
        .unwrap()
        .run();
        sys.block_on(srv).unwrap();
    });

    private_thread.join().unwrap();
    public_thread.join().unwrap();
# }
    Ok(())
}

```

## Configurable routes pattern cardinality

Let's say you have on your app a route to fetch posts by language and by slug `GET /posts/{language}/{slug}`.
By default, actix-web-prom will provide metrics for the whole route with the label `endpoint` set to the pattern `/posts/{language}/{slug}`.
This is great but you cannot differentiate metrics across languages (as there is only a limited set of them).
Actix-web-prom can be configured to allow for more cardinality on some route params.

The default label omits regex constraints. For example, a successful request to
`/y/2025` on the route `/y/{y:\d{4}}` has the label `endpoint="/y/{y}"`.
If you keep `y` in `cardinality_keep_params`, the label is `endpoint="/y/2025"`.

For that you need to add a middleware to pass some [extensions data](https://blog.adamchalmers.com/what-are-extensions/), specifically the `MetricsConfig` struct that contains the list of params you want to keep cardinality on.

```rust
use actix_web::{dev::Service, web, HttpMessage, HttpResponse};
use actix_web_prom::MetricsConfig;

async fn handler() -> HttpResponse {
    HttpResponse::Ok().finish()
}

web::resource("/posts/{language}/{slug}")
    .wrap_fn(|req, srv| {
        req.extensions_mut().insert::<MetricsConfig>(
            MetricsConfig { cardinality_keep_params: vec!["language".to_string()] }
        );
        srv.call(req)
    })
    .route(web::get().to(handler));
```

See the full example `with_cardinality_on_params.rs`.

If you define routes with attribute macros such as `#[route]` or `#[get]`, pass a named middleware function to `from_fn` instead.
This needs `actix-web` 4.9 or later.

```rust
use actix_web::{
    Error, HttpMessage, HttpResponse,
    body::MessageBody,
    dev::{ServiceRequest, ServiceResponse},
    get,
    middleware::{Next, from_fn},
};
use actix_web_prom::MetricsConfig;

async fn keep_language(
    req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    req.extensions_mut().insert(MetricsConfig {
        cardinality_keep_params: vec!["language".to_string()],
    });
    next.call(req).await
}

#[get("/posts/{language}/{slug}", wrap = "from_fn(keep_language)")]
async fn get_post() -> HttpResponse {
    HttpResponse::Ok().finish()
}
```

If an inner middleware returns an `Err`, the `endpoint` label is the route pattern and
ignores `cardinality_keep_params`. The pattern comes from the path that the metrics
middleware receives. If you use `NormalizePath`, register it after the metrics middleware
so that it runs first:

```rust,no_run
use actix_web::{App, middleware::NormalizePath};
use actix_web_prom::PrometheusMetricsBuilder;

let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();
let app = App::new()
    .wrap(prometheus)
    .wrap(NormalizePath::trim());
```

## Configurable metric names

Use `ActixMetricsConfiguration` to change metric names. The builder adds the
namespace prefix, so this example exports `api_request_duration_seconds`.

```rust
use actix_web_prom::{ActixMetricsConfiguration, PrometheusMetricsBuilder};

let prometheus = PrometheusMetricsBuilder::new("api")
    .endpoint("/metrics")
    .metrics_configuration(
        ActixMetricsConfiguration::default()
            .http_request_duration_seconds_name("request_duration_seconds"),
    )
    .build()
    .unwrap();
```

See the full example in `configuring_default_metrics.rs`.

## Masking unknown paths

This is useful to avoid producting lots and lots of useless metrics due to bots on the internet.

What this does is transform a path that will never be found (404) into *one single
metric*. So, if you want metrics about every single path that is hit, even if it doesn't
exist, avoid this section altogether.

```rust,no_run
use actix_web_prom::PrometheusMetricsBuilder;

PrometheusMetricsBuilder::new("api")
    .endpoint("/metrics")
    .mask_unmatched_patterns("UNKNOWN")
    .build()
    .unwrap();
```

The above will convert all `/<nonexistent-path>` into `UNKNOWN`:

```text
api_http_request_duration_seconds_sum{endpoint="/favicon.ico",method="GET",status="400"} 0.000424898
```

becomes

```text
api_http_request_duration_seconds_sum{endpoint="UNKNOWN",method="GET",status="400"} 0.000424898
```
*/
#![deny(missing_docs)]

use log::{error, warn};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::{Future, Ready, ready};
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use actix_web::{
    Error, Handler, HttpMessage, HttpResponse,
    body::{BodySize, EitherBody, MessageBody},
    dev::{self, Service, ServiceRequest, ServiceResponse, Transform},
    http::{
        Method, StatusCode, Uri, Version,
        header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderValue},
    },
    web::Bytes,
};
use futures_core::ready;
use pin_project_lite::pin_project;
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, Opts, Registry, TextEncoder,
};

use regex::RegexSet;
use strfmt::{FmtError, strfmt_map};

/// `MetricsConfig` define middleware and config struct to change the behaviour of the metrics
/// struct to define some particularities
#[derive(Debug, Clone)]
pub struct MetricsConfig {
    /// Parameter names whose values appear in the endpoint label. If a scope and
    /// a resource use the same name, each occurrence keeps its own value.
    pub cardinality_keep_params: Vec<String>,
}

#[derive(Debug)]
/// Builder to create new `PrometheusMetrics` struct.HistogramVec
///
/// It allows setting optional parameters like registry, buckets, etc.
pub struct PrometheusMetricsBuilder {
    namespace: String,
    endpoint: Option<String>,
    const_labels: HashMap<String, String>,
    registry: Registry,
    buckets: Vec<f64>,
    exclude: HashSet<String>,
    exclude_regex: Vec<String>,
    exclude_status: HashSet<StatusCode>,
    unmatched_patterns_mask: Option<String>,
    metrics_configuration: ActixMetricsConfiguration,
}

impl PrometheusMetricsBuilder {
    /// Create new `PrometheusMetricsBuilder`
    ///
    /// namespace example: "actix"
    #[must_use]
    pub fn new(namespace: &str) -> Self {
        Self {
            namespace: namespace.into(),
            endpoint: None,
            const_labels: HashMap::new(),
            registry: Registry::new(),
            buckets: prometheus::DEFAULT_BUCKETS.to_vec(),
            exclude: HashSet::new(),
            exclude_regex: Vec::new(),
            exclude_status: HashSet::new(),
            unmatched_patterns_mask: None,
            metrics_configuration: ActixMetricsConfiguration::default(),
        }
    }

    /// Set actix web endpoint
    ///
    /// Example: "/metrics"
    ///
    /// The middleware replaces the response of the inner service for this path. To serve
    /// the metrics from a normal route, use [`PrometheusMetrics::handler`] instead.
    #[must_use]
    pub fn endpoint(mut self, value: &str) -> Self {
        self.endpoint = Some(value.into());
        self
    }

    /// Set histogram buckets
    #[must_use]
    pub fn buckets(mut self, value: &[f64]) -> Self {
        self.buckets = value.to_vec();
        self
    }

    /// Set labels to add on every metrics
    #[must_use]
    pub fn const_labels(mut self, value: HashMap<String, String>) -> Self {
        self.const_labels = value;
        self
    }

    /// Set registry
    ///
    /// By default one is set and is internal to `PrometheusMetrics`
    #[must_use]
    pub fn registry(mut self, value: Registry) -> Self {
        self.registry = value;
        self
    }

    /// Ignore and do not record metrics for specified path.
    #[must_use]
    pub fn exclude<T: Into<String>>(mut self, path: T) -> Self {
        self.exclude.insert(path.into());
        self
    }

    /// Ignore and do not record metrics for paths matching the regex.
    #[must_use]
    pub fn exclude_regex<T: Into<String>>(mut self, path: T) -> Self {
        self.exclude_regex.push(path.into());
        self
    }

    /// Ignore and do not record metrics for paths returning the status code.
    #[must_use]
    pub fn exclude_status<T: Into<StatusCode>>(mut self, status: T) -> Self {
        self.exclude_status.insert(status.into());
        self
    }

    /// Replaces the request path with the supplied mask if no actix-web handler is matched
    #[must_use]
    pub fn mask_unmatched_patterns<T: Into<String>>(mut self, mask: T) -> Self {
        self.unmatched_patterns_mask = Some(mask.into());
        self
    }

    /// Set metrics configuration
    #[must_use]
    pub fn metrics_configuration(mut self, value: ActixMetricsConfiguration) -> Self {
        self.metrics_configuration = value;
        self
    }

    /// Instantiate `PrometheusMetrics` struct
    ///
    /// # Errors
    /// It will return an error that implements Error + Send + Sync
    pub fn build(self) -> Result<PrometheusMetrics, Box<dyn std::error::Error + Send + Sync>> {
        let labels_vec = self.metrics_configuration.labels.clone().to_vec();
        let labels = &labels_vec
            .iter()
            .map(std::string::String::as_str)
            .collect::<Vec<&str>>();

        let http_requests_total_opts = Opts::new(
            self.metrics_configuration.http_requests_total_name.clone(),
            "Total number of HTTP requests",
        )
        .namespace(&self.namespace)
        .const_labels(self.const_labels.clone());

        let http_requests_total = IntCounterVec::new(http_requests_total_opts, labels)?;

        let http_request_duration_seconds_opts = HistogramOpts::new(
            self.metrics_configuration
                .http_request_duration_seconds_name
                .clone(),
            "HTTP request duration in seconds for all requests",
        )
        .namespace(&self.namespace)
        .buckets(self.buckets.clone())
        .const_labels(self.const_labels.clone());

        let http_request_duration_seconds =
            HistogramVec::new(http_request_duration_seconds_opts, labels)?;

        self.registry
            .register(Box::new(http_requests_total.clone()))?;
        self.registry
            .register(Box::new(http_request_duration_seconds.clone()))?;

        let exclude_regex = RegexSet::new(self.exclude_regex)?;

        Ok(PrometheusMetrics {
            http_requests_total,
            http_request_duration_seconds,
            registry: self.registry,
            namespace: self.namespace,
            endpoint: self.endpoint,
            const_labels: self.const_labels,
            exclude: self.exclude,
            exclude_regex,
            exclude_status: self.exclude_status,
            enable_http_version_label: self.metrics_configuration.labels.version.is_some(),
            unmatched_patterns_mask: self.unmatched_patterns_mask,
        })
    }
}

#[derive(Debug, Clone)]
///Configurations for the labels used in metrics
pub struct LabelsConfiguration {
    endpoint: String,
    method: String,
    status: String,
    version: Option<String>,
}

impl Default for LabelsConfiguration {
    fn default() -> Self {
        Self {
            endpoint: String::from("endpoint"),
            method: String::from("method"),
            status: String::from("status"),
            version: None,
        }
    }
}

impl LabelsConfiguration {
    fn to_vec(&self) -> Vec<String> {
        let mut labels = vec![
            self.endpoint.clone(),
            self.method.clone(),
            self.status.clone(),
        ];
        if let Some(version) = self.version.clone() {
            labels.push(version);
        }
        labels
    }

    /// set http method label
    #[must_use]
    pub fn method(mut self, name: &str) -> Self {
        name.clone_into(&mut self.method);
        self
    }

    /// set http endpoint label
    #[must_use]
    pub fn endpoint(mut self, name: &str) -> Self {
        name.clone_into(&mut self.endpoint);
        self
    }

    /// set http status label
    #[must_use]
    pub fn status(mut self, name: &str) -> Self {
        name.clone_into(&mut self.status);
        self
    }

    /// set http version label
    #[must_use]
    pub fn version(mut self, name: &str) -> Self {
        self.version = Some(name.to_owned());
        self
    }
}

#[derive(Debug, Clone)]
/// Configuration for the collected metrics
///
/// Stores individual metric configuration objects
pub struct ActixMetricsConfiguration {
    http_requests_total_name: String,
    http_request_duration_seconds_name: String,
    labels: LabelsConfiguration,
}

impl Default for ActixMetricsConfiguration {
    fn default() -> Self {
        Self {
            http_requests_total_name: String::from("http_requests_total"),
            http_request_duration_seconds_name: String::from("http_request_duration_seconds"),
            labels: LabelsConfiguration::default(),
        }
    }
}

impl ActixMetricsConfiguration {
    /// Set the labels collected for the metrics
    #[must_use]
    pub fn labels(mut self, labels: LabelsConfiguration) -> Self {
        self.labels = labels;
        self
    }

    /// Set name for `http_requests_total` metric
    #[must_use]
    pub fn http_requests_total_name(mut self, name: &str) -> Self {
        name.clone_into(&mut self.http_requests_total_name);
        self
    }

    /// Set the request duration histogram name without the namespace prefix.
    /// The default is `http_request_duration_seconds`.
    #[must_use]
    pub fn http_request_duration_seconds_name(mut self, name: &str) -> Self {
        name.clone_into(&mut self.http_request_duration_seconds_name);
        self
    }

    /// Alias for [`Self::http_request_duration_seconds_name`].
    #[deprecated(note = "use `http_request_duration_seconds_name` instead")]
    #[must_use]
    pub fn http_requests_duration_seconds_name(self, name: &str) -> Self {
        self.http_request_duration_seconds_name(name)
    }
}

#[derive(Clone)]
#[must_use = "must be set up as middleware for actix-web"]
/// By default two metrics are tracked (this assumes the namespace `actix_web_prom`):
///
///   - `actix_web_prom_http_requests_total` (labels: endpoint, method, status): the total
///     number of HTTP requests handled by the actix `HttpServer`.
///
///   - `actix_web_prom_http_request_duration_seconds` (labels: endpoint, method,
///     status): the request duration for all HTTP requests handled by the actix
///     `HttpServer`.
pub struct PrometheusMetrics {
    pub(crate) http_requests_total: IntCounterVec,
    pub(crate) http_request_duration_seconds: HistogramVec,

    /// exposed registry for custom prometheus metrics
    pub registry: Registry,
    #[allow(dead_code)]
    pub(crate) namespace: String,
    pub(crate) endpoint: Option<String>,
    #[allow(dead_code)]
    pub(crate) const_labels: HashMap<String, String>,

    pub(crate) exclude: HashSet<String>,
    pub(crate) exclude_regex: RegexSet,
    pub(crate) exclude_status: HashSet<StatusCode>,
    pub(crate) enable_http_version_label: bool,
    pub(crate) unmatched_patterns_mask: Option<String>,
}

impl PrometheusMetrics {
    /// Create a request handler that responds with the metrics.
    ///
    /// Register it as a route, and do not set [`PrometheusMetricsBuilder::endpoint`] to the
    /// same path. The handler responds with status 500 if it cannot encode the metrics.
    ///
    /// ```
    /// use actix_web::{App, web};
    /// use actix_web_prom::PrometheusMetricsBuilder;
    ///
    /// let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();
    /// let app = App::new()
    ///     .route("/metrics", web::get().to(prometheus.handler()))
    ///     .wrap(prometheus);
    /// ```
    #[must_use]
    pub fn handler(&self) -> impl Handler<(), Output = HttpResponse> + use<> {
        let metrics = Arc::new(self.clone());
        move || {
            let (status, content_type, body) = metrics.metrics_response();
            ready(
                HttpResponse::build(status)
                    .insert_header((CONTENT_TYPE, content_type))
                    .body(body),
            )
        }
    }

    fn metrics_response(&self) -> (StatusCode, HeaderValue, String) {
        match self.metrics() {
            Ok(body) => (
                StatusCode::OK,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
                body,
            ),
            Err(e) => {
                error!("Failed to encode metrics: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                    String::new(),
                )
            }
        }
    }

    // Records a request whose inner service returned an error instead of a response.
    fn record_error(
        &self,
        error: &Error,
        uri: &Uri,
        pattern: Option<String>,
        method: &Method,
        version: Version,
        clock: Instant,
    ) {
        let path = uri.path();
        let was_path_matched = pattern.is_some() || self.matches(path, method);
        let fallback_pattern = pattern.as_deref().unwrap_or(path);
        let endpoint = pattern
            .as_deref()
            .map_or(Cow::Borrowed(path), normalize_pattern);

        self.update_metrics(
            version,
            &endpoint,
            fallback_pattern,
            method,
            // Do not call error_response() here. InternalError::from_response gives out its
            // response only once, and actix-web needs it to answer the client.
            error.as_response_error().status_code(),
            clock,
            was_path_matched,
        );
    }

    fn metrics(&self) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let families = self.registry.gather();
        let encoder = TextEncoder::new();
        let mut buffer = vec![];
        encoder.encode(&families, &mut buffer)?;

        #[cfg(all(feature = "process", target_os = "linux"))]
        {
            use prometheus::{core::Collector, process_collector::ProcessCollector};
            use std::sync::LazyLock;

            // The default registry already includes a process collector. A custom
            // registry can also supply some or all of these families.
            static PROCESS: LazyLock<ProcessCollector> = LazyLock::new(ProcessCollector::for_self);
            let missing = |name: &str| !families.iter().any(|family| family.name() == name);
            if PROCESS.desc().iter().any(|desc| missing(&desc.fq_name)) {
                let mut extra = PROCESS.collect();
                extra.retain(|family| missing(family.name()));
                encoder.encode(&extra, &mut buffer)?;
            }
        }

        Ok(String::from_utf8(buffer)?)
    }

    fn matches(&self, path: &str, method: &Method) -> bool {
        if let Some(ref endpoint) = self.endpoint {
            endpoint == path && method == Method::GET
        } else {
            false
        }
    }

    fn update_metrics(
        &self,
        http_version: Version,
        mixed_pattern: &str,
        fallback_pattern: &str,
        method: &Method,
        status: StatusCode,
        clock: Instant,
        was_path_matched: bool,
    ) {
        if self.exclude.contains(mixed_pattern)
            || self.exclude_regex.is_match(mixed_pattern)
            || self.exclude_status.contains(&status)
        {
            return;
        }

        // do not record mixed patterns that were considered invalid by the server
        let final_pattern = if fallback_pattern != mixed_pattern && (status == 404 || status == 405)
        {
            fallback_pattern
        } else {
            mixed_pattern
        };

        let final_pattern = if was_path_matched {
            final_pattern
        } else if let Some(mask) = &self.unmatched_patterns_mask {
            mask
        } else {
            final_pattern
        };

        let label_values = [
            final_pattern,
            method.as_str(),
            status.as_str(),
            Self::http_version_label(http_version),
        ];
        let label_values = if self.enable_http_version_label {
            &label_values[..]
        } else {
            &label_values[..3]
        };

        let elapsed = clock.elapsed();
        let duration =
            (elapsed.as_secs() as f64) + f64::from(elapsed.subsec_nanos()) / 1_000_000_000_f64;
        self.http_request_duration_seconds
            .with_label_values(label_values)
            .observe(duration);

        self.http_requests_total
            .with_label_values(label_values)
            .inc();
    }

    fn http_version_label(version: Version) -> &'static str {
        match version {
            v if v == Version::HTTP_09 => "HTTP/0.9",
            v if v == Version::HTTP_10 => "HTTP/1.0",
            v if v == Version::HTTP_11 => "HTTP/1.1",
            v if v == Version::HTTP_2 => "HTTP/2.0",
            v if v == Version::HTTP_3 => "HTTP/3.0",
            _ => "<unrecognized>",
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for PrometheusMetrics
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
{
    type Response = ServiceResponse<EitherBody<StreamLog<B>, StreamLog<String>>>;
    type Error = Error;
    type InitError = ();
    type Transform = PrometheusMetricsMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(PrometheusMetricsMiddleware {
            service,
            inner: Arc::new(self.clone()),
        }))
    }
}

pin_project! {
    #[doc(hidden)]
    pub struct LoggerResponse<S>
        where
        S: Service<ServiceRequest>,
    {
        #[pin]
        fut: S::Future,
        time: Instant,
        inner: Arc<PrometheusMetrics>,
        // An error does not carry its request, and holding an HttpRequest clone makes
        // actix-web panic during routing. Keep only what the labels need.
        uri: Uri,
        pattern: Option<String>,
        method: Method,
        version: Version,
        _t: PhantomData<()>,
    }
}

impl<S, B> Future for LoggerResponse<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
{
    type Output = Result<ServiceResponse<EitherBody<StreamLog<B>, StreamLog<String>>>, Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();

        let res = match ready!(this.fut.poll(cx)) {
            Ok(res) => res,
            Err(e) => {
                this.inner.record_error(
                    &e,
                    this.uri,
                    this.pattern.take(),
                    this.method,
                    *this.version,
                    *this.time,
                );
                return Poll::Ready(Err(e));
            }
        };

        let time = *this.time;
        let req = res.request();
        let method = req.method().clone();
        let version = req.version();
        // Look the pattern up again. Inner middleware can rewrite the path, and guards can
        // select a different resource during routing.
        let full_pattern = req.match_pattern();
        let was_path_matched = full_pattern.is_some();

        let path = req.path().to_string();
        let fallback_pattern = full_pattern.clone().unwrap_or(path.clone());

        let mixed_pattern = match full_pattern {
            None => path.clone(),
            Some(pattern) => format_pattern(&pattern, req).unwrap_or_else(|err| {
                warn!("Cannot build mixed cardinality pattern {pattern}: {err}");
                pattern
            }),
        };

        let inner = this.inner.clone();

        Poll::Ready(Ok(res.map_body(move |head, body| {
            // We short circuit the response status and body to serve the endpoint
            // automagically. This way the user does not need to set the middleware *AND*
            // an endpoint to serve middleware results. The user is only required to set
            // the middleware and tell us what the endpoint should be.
            if inner.matches(&path, &method) {
                let (status, content_type, metrics_body) = inner.metrics_response();
                head.status = status;
                head.headers.insert(CONTENT_TYPE, content_type);
                // The encoding described the body that we replace.
                head.headers.remove(CONTENT_ENCODING);

                EitherBody::right(StreamLog {
                    body: metrics_body,
                    size: 0,
                    clock: time,
                    inner,
                    status: head.status,
                    mixed_pattern,
                    fallback_pattern,
                    method,
                    version,
                    was_path_matched: true,
                })
            } else {
                EitherBody::left(StreamLog {
                    body,
                    size: 0,
                    clock: time,
                    inner,
                    status: head.status,
                    mixed_pattern,
                    fallback_pattern,
                    method,
                    version,
                    was_path_matched,
                })
            }
        })))
    }
}

// Actix counts nested braces when it looks for the end of a parameter.
// In {year:\d{4}}, only the outer closing brace belongs to the placeholder.
fn split_param(pattern: &str) -> Option<(&str, &str, &str)> {
    let (prefix, rest) = pattern.split_once('{')?;
    if prefix.contains('}') {
        return None;
    }
    let mut depth = 1usize;
    let end = rest.find(|ch| {
        match ch {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        depth == 0
    })?;
    Some((prefix, &rest[..end], &rest[end + 1..]))
}

fn normalize_pattern(pattern: &str) -> Cow<'_, str> {
    if !pattern.contains(':') {
        return Cow::Borrowed(pattern);
    }

    let mut normalized = String::with_capacity(pattern.len());
    let mut suffix = pattern;
    while let Some((prefix, param, rest)) = split_param(suffix) {
        let name = param.split_once(':').map_or(param, |(name, _)| name);
        normalized.push_str(prefix);
        normalized.push('{');
        normalized.push_str(name);
        normalized.push('}');
        suffix = rest;
    }
    if suffix.contains(['{', '}']) {
        return Cow::Borrowed(pattern);
    }
    normalized.push_str(suffix);
    Cow::Owned(normalized)
}

fn format_pattern(route: &str, req: &actix_web::HttpRequest) -> strfmt::Result<String> {
    let pattern = normalize_pattern(route);
    let extensions = req.extensions();
    let keep = extensions
        .get::<MetricsConfig>()
        .map(|config| config.cardinality_keep_params.as_slice())
        .unwrap_or_default();
    if keep.is_empty() && captures_match(&pattern, req) {
        return Ok(pattern.into_owned());
    }

    // Aliases can reorder names, and nested scopes can reuse them.
    let mut captures: HashMap<_, VecDeque<_>> = HashMap::new();
    for (name, value) in route_params(route, req) {
        captures.entry(name).or_default().push_back(value);
    }
    strfmt_map(&pattern, |mut field| {
        let name = field.key;
        let missing = || FmtError::KeyError(name.to_owned());
        let values = captures.get_mut(name).ok_or_else(missing)?;
        if keep.iter().any(|key| key == name) {
            field.str(values.pop_front().ok_or_else(missing)?)
        } else {
            field.str(&format!("{{{name}}}"))
        }
    })
}

// Actix yields each parameter followed by any named groups in its constraint.
// Those groups are slices of the parameter, even when their names also occur
// elsewhere in the route.
fn route_params<'a>(
    mut route: &str,
    req: &'a actix_web::HttpRequest,
) -> impl Iterator<Item = (&'a str, &'a str)> {
    let mut previous: Option<(&str, &str)> = None;
    req.match_info().iter().filter(move |&(name, value)| {
        if let Some((field, param)) = previous {
            let outer = param.as_bytes().as_ptr_range();
            if outer.contains(&value.as_ptr()) {
                return false;
            }
            // An empty group at the end shares its position with an adjacent parameter.
            if value.is_empty()
                && value.as_ptr() == outer.end
                && (field.contains(&format!("?P<{name}>")) || field.contains(&format!("?<{name}>")))
            {
                return false;
            }
        }
        let (_, field, rest) = split_param(route).unwrap_or_default();
        route = rest;
        previous = Some((field, value));
        true
    })
}

// Guards and aliases can leave match_pattern() and match_info() out of sync.
fn captures_match(mut pattern: &str, req: &actix_web::HttpRequest) -> bool {
    for (key, _) in req.match_info().iter() {
        let Some((_, name, suffix)) = split_param(pattern) else {
            return false;
        };
        if name != key {
            return false;
        }
        pattern = suffix;
    }
    !pattern.contains(['{', '}'])
}

#[doc(hidden)]
/// Middleware service for PrometheusMetrics
pub struct PrometheusMetricsMiddleware<S> {
    service: S,
    inner: Arc<PrometheusMetrics>,
}

impl<S, B> Service<ServiceRequest> for PrometheusMetricsMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
{
    type Response = ServiceResponse<EitherBody<StreamLog<B>, StreamLog<String>>>;
    type Error = S::Error;
    type Future = LoggerResponse<S>;

    dev::forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let uri = req.uri().clone();
        let pattern = req.match_pattern();
        let method = req.method().clone();
        let version = req.version();

        LoggerResponse {
            fut: self.service.call(req),
            time: Instant::now(),
            inner: self.inner.clone(),
            uri,
            pattern,
            method,
            version,
            _t: PhantomData,
        }
    }
}

pin_project! {
    #[doc(hidden)]
    pub struct StreamLog<B> {
        #[pin]
        body: B,
        size: usize,
        clock: Instant,
        inner: Arc<PrometheusMetrics>,
        status: StatusCode,
        // a route pattern with some params not-filled and some params filled in by user-defined
        mixed_pattern: String,
        fallback_pattern: String,
        method: Method,
        version: Version,
        was_path_matched: bool
    }


    impl<B> PinnedDrop for StreamLog<B> {
        fn drop(this: Pin<&mut Self>) {
            // update the metrics for this request at the very end of responding
            this.inner
                .update_metrics(this.version, &this.mixed_pattern, &this.fallback_pattern, &this.method, this.status, this.clock, this.was_path_matched);
        }
    }
}

impl<B: MessageBody> MessageBody for StreamLog<B> {
    type Error = B::Error;

    fn size(&self) -> BodySize {
        self.body.size()
    }

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, Self::Error>>> {
        let this = self.project();
        match ready!(this.body.poll_next(cx)) {
            Some(Ok(chunk)) => {
                *this.size += chunk.len();
                Poll::Ready(Some(Ok(chunk)))
            }
            Some(Err(err)) => Poll::Ready(Some(Err(err))),
            None => Poll::Ready(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::dev::Service;
    use actix_web::test::{TestRequest, call_and_read_body, call_service, init_service, read_body};
    use actix_web::{App, HttpMessage, HttpResponse, Resource, Scope, web};

    use prometheus::{Counter, Opts};

    #[test]
    fn normalize_pattern_strips_constraints() {
        assert_eq!(normalize_pattern("/api/{tail:.*}"), "/api/{tail}");
        assert_eq!(normalize_pattern("/users/{id:[0-9]+}"), "/users/{id}");
        assert_eq!(normalize_pattern(r"/y/{y:\d{4}}"), "/y/{y}");
        assert_eq!(
            normalize_pattern(r"/time:{t:\d{2}:\d{2}}/{zone}"),
            "/time:{t}/{zone}"
        );
        assert_eq!(normalize_pattern(r"/{code:\{\d{4}\}}"), "/{code}");
        assert_eq!(
            normalize_pattern(r"/{date:\d{4}-\d{2}-\d{2}}/{id:[a-z]{2,5}}"),
            "/{date}/{id}"
        );
        assert_eq!(normalize_pattern("/plain/{name}"), "/plain/{name}");
        assert_eq!(normalize_pattern("/no/params"), "/no/params");
        assert_eq!(normalize_pattern(r"/{y:\d{4}}/été"), "/{y}/été");
        for malformed in ["/{id:.*", "/{id:.*}}", "/}/{id:.*}"] {
            assert_eq!(normalize_pattern(malformed), malformed);
        }
    }

    #[actix_web::test]
    async fn middleware_basic() {
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/health_check").to(HttpResponse::Ok)),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/health_check").to_request()).await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_service(&app, TestRequest::with_uri("/metrics").to_request()).await;
        assert_eq!(
            res.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = String::from_utf8(read_body(res).await.to_vec()).unwrap();
        assert!(&body.contains(
            &String::from_utf8(web::Bytes::from(
                "# HELP actix_web_prom_http_request_duration_seconds HTTP request duration in seconds for all requests
# TYPE actix_web_prom_http_request_duration_seconds histogram
actix_web_prom_http_request_duration_seconds_bucket{endpoint=\"/health_check\",method=\"GET\",status=\"200\",le=\"0.005\"} 1
"
        ).to_vec()).unwrap()));
        assert!(body.contains("actix_web_prom_http_request_duration_seconds_sum{"));
        assert!(body.contains("actix_web_prom_http_request_duration_seconds_count{"));
        assert!(!body.contains("actix_web_prom_http_requests_duration_seconds"));
        assert!(
            body.contains(
                &String::from_utf8(
                    web::Bytes::from(
                        "# HELP actix_web_prom_http_requests_total Total number of HTTP requests
# TYPE actix_web_prom_http_requests_total counter
actix_web_prom_http_requests_total{endpoint=\"/health_check\",method=\"GET\",status=\"200\"} 1
"
                    )
                    .to_vec()
                )
                .unwrap()
            )
        );
    }

    #[actix_web::test]
    async fn handler_serves_metrics_through_inner_middleware() {
        let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();
        let app = init_service(
            App::new()
                .route("/health", web::get().to(HttpResponse::Ok))
                .route("/metrics", web::get().to(prometheus.handler()))
                .default_service(web::to(|| async {
                    HttpResponse::NotFound().body("default service")
                }))
                .wrap_fn(|req, srv| {
                    let fut = srv.call(req);
                    async move {
                        let mut res = fut.await?;
                        let status = HeaderValue::from_str(res.status().as_str()).unwrap();
                        res.headers_mut()
                            .insert("x-inner-status".parse().unwrap(), status);
                        Ok::<_, Error>(res)
                    }
                })
                .wrap(prometheus),
        )
        .await;

        call_and_read_body(&app, TestRequest::with_uri("/health").to_request()).await;
        call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;

        let res = call_service(&app, TestRequest::with_uri("/metrics").to_request()).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get("x-inner-status").unwrap(), "200");
        assert_eq!(
            res.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = String::from_utf8(read_body(res).await.to_vec()).unwrap();
        for endpoint in ["/health", "/metrics"] {
            let line = format!(
                r#"api_http_requests_total{{endpoint="{endpoint}",method="GET",status="200"}} 1"#
            );
            assert!(body.contains(&line), "{body}");
        }
    }

    #[actix_web::test]
    async fn handler_works_without_middleware() {
        let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();
        let counter = Counter::new("my_counter", "help").unwrap();
        prometheus
            .registry
            .register(Box::new(counter.clone()))
            .unwrap();
        counter.inc();

        let app = init_service(App::new().service(
            web::scope("/internal").route("/metrics", web::get().to(prometheus.handler())),
        ))
        .await;

        let req = TestRequest::with_uri("/internal/metrics").to_request();
        let body = String::from_utf8(call_and_read_body(&app, req).await.to_vec()).unwrap();
        assert!(body.contains("my_counter 1"), "{body}");
    }

    #[actix_web::test]
    async fn middleware_endpoint_drops_content_encoding_of_replaced_body() {
        let prometheus = PrometheusMetricsBuilder::new("api")
            .endpoint("/metrics")
            .build()
            .unwrap();
        let app = init_service(
            App::new()
                .default_service(web::to(|| async {
                    HttpResponse::NotFound()
                        .insert_header((CONTENT_ENCODING, "gzip"))
                        .body("compressed")
                }))
                .wrap(prometheus),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/metrics").to_request()).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(!res.headers().contains_key(CONTENT_ENCODING));

        let res = call_service(&app, TestRequest::with_uri("/other").to_request()).await;
        assert_eq!(res.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    }

    #[actix_web::test]
    async fn middleware_http_version() {
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .metrics_configuration(
                ActixMetricsConfiguration::default()
                    .labels(LabelsConfiguration::default().version("version")),
            )
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/health_check").to(HttpResponse::Ok)),
        )
        .await;

        let test_cases = HashMap::from([
            (Version::HTTP_09, 1),
            (Version::HTTP_10, 2),
            (Version::HTTP_11, 5),
            (Version::HTTP_2, 7),
            (Version::HTTP_3, 11),
        ]);

        for (http_version, repeats) in &test_cases {
            for _ in 0..*repeats {
                let res = call_service(
                    &app,
                    TestRequest::with_uri("/health_check")
                        .version(*http_version)
                        .to_request(),
                )
                .await;
                assert!(res.status().is_success());
                assert_eq!(read_body(res).await, "");
            }
        }

        let res = call_service(&app, TestRequest::with_uri("/metrics").to_request()).await;
        assert_eq!(
            res.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = String::from_utf8(read_body(res).await.to_vec()).unwrap();
        println!("Body: {body}");
        for (http_version, repeats) in test_cases {
            assert!(&body.contains(
                &String::from_utf8(web::Bytes::from(
                    format!(
                        "actix_web_prom_http_request_duration_seconds_bucket{{endpoint=\"/health_check\",method=\"GET\",status=\"200\",version=\"{}\",le=\"0.005\"}} {}
", PrometheusMetrics::http_version_label(http_version), repeats)
            ).to_vec()).unwrap()));

            assert!(&body.contains(
                &String::from_utf8(web::Bytes::from(
                    format!(
                        "actix_web_prom_http_requests_total{{endpoint=\"/health_check\",method=\"GET\",status=\"200\",version=\"{}\"}} {}
", PrometheusMetrics::http_version_label(http_version), repeats)
            ).to_vec()).unwrap()));
        }
    }

    #[actix_web::test]
    async fn middleware_scope() {
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/internal/metrics")
            .build()
            .unwrap();

        let app = init_service(
            App::new().service(
                web::scope("/internal")
                    .wrap(prometheus)
                    .service(web::resource("/health_check").to(HttpResponse::Ok)),
            ),
        )
        .await;

        let res = call_service(
            &app,
            TestRequest::with_uri("/internal/health_check").to_request(),
        )
        .await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_service(
            &app,
            TestRequest::with_uri("/internal/metrics").to_request(),
        )
        .await;
        assert_eq!(
            res.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = String::from_utf8(read_body(res).await.to_vec()).unwrap();
        assert!(&body.contains(
            &String::from_utf8(web::Bytes::from(
                "# HELP actix_web_prom_http_request_duration_seconds HTTP request duration in seconds for all requests
# TYPE actix_web_prom_http_request_duration_seconds histogram
actix_web_prom_http_request_duration_seconds_bucket{endpoint=\"/internal/health_check\",method=\"GET\",status=\"200\",le=\"0.005\"} 1
"
        ).to_vec()).unwrap()));
        assert!(body.contains(
            &String::from_utf8(
                web::Bytes::from(
                    "# HELP actix_web_prom_http_requests_total Total number of HTTP requests
# TYPE actix_web_prom_http_requests_total counter
actix_web_prom_http_requests_total{endpoint=\"/internal/health_check\",method=\"GET\",status=\"200\"} 1
"
                )
                .to_vec()
            )
            .unwrap()
        ));
    }

    #[actix_web::test]
    async fn middleware_match_pattern() {
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/resource/{id}").to(HttpResponse::Ok)),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/resource/123").to_request()).await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = String::from_utf8(res.to_vec()).unwrap();
        assert!(&body.contains(
            &String::from_utf8(web::Bytes::from(
                "# HELP actix_web_prom_http_request_duration_seconds HTTP request duration in seconds for all requests
# TYPE actix_web_prom_http_request_duration_seconds histogram
actix_web_prom_http_request_duration_seconds_bucket{endpoint=\"/resource/{id}\",method=\"GET\",status=\"200\",le=\"0.005\"} 1
"
        ).to_vec()).unwrap()));
        assert!(
            body.contains(
                &String::from_utf8(
                    web::Bytes::from(
                        "# HELP actix_web_prom_http_requests_total Total number of HTTP requests
# TYPE actix_web_prom_http_requests_total counter
actix_web_prom_http_requests_total{endpoint=\"/resource/{id}\",method=\"GET\",status=\"200\"} 1
"
                    )
                    .to_vec()
                )
                .unwrap()
            )
        );
    }

    #[actix_web::test]
    async fn middleware_match_pattern_with_constraint() {
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/resource/{id:[0-9]+}").to(HttpResponse::Ok)),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/resource/123").to_request()).await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = String::from_utf8(res.to_vec()).unwrap();
        assert!(body.contains(
            "actix_web_prom_http_requests_total{endpoint=\"/resource/{id}\",method=\"GET\",status=\"200\"} 1"
        ));
    }

    #[actix_web::test]
    async fn middleware_excludes_guard_fallback_by_original_pattern() {
        let pattern = "/resource/{id:[0-9]+}";
        let prometheus = PrometheusMetricsBuilder::new("api")
            .endpoint("/metrics")
            .exclude(pattern)
            .build()
            .unwrap();
        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(
                    web::resource(pattern)
                        .guard(actix_web::guard::Post())
                        .to(HttpResponse::Ok),
                )
                .default_service(web::to(HttpResponse::Ok)),
        )
        .await;

        for request in [TestRequest::get(), TestRequest::post()] {
            let res = call_service(&app, request.uri("/resource/123").to_request()).await;
            assert_eq!(res.status(), StatusCode::OK);
            read_body(res).await;
        }

        let body = call_and_read_body(&app, TestRequest::get().uri("/metrics").to_request()).await;
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains(
            r#"api_http_requests_total{endpoint="/resource/{id}",method="POST",status="200"} 1"#
        ));
        assert!(!body.contains(r#"method="GET""#), "{body}");
    }

    #[actix_web::test]
    async fn middleware_preserves_pattern_when_alias_captures_a_different_parameter() {
        let prometheus = PrometheusMetricsBuilder::new("api")
            .endpoint("/metrics")
            .build()
            .unwrap();
        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource(["/old/{id:[0-9]+}", "/new/{name}"]).to(HttpResponse::Ok)),
        )
        .await;

        let res = call_service(&app, TestRequest::get().uri("/new/abc").to_request()).await;
        assert_eq!(res.status(), StatusCode::OK);
        read_body(res).await;

        let body = call_and_read_body(&app, TestRequest::get().uri("/metrics").to_request()).await;
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains(
            r#"api_http_requests_total{endpoint="/old/{id:[0-9]+}",method="GET",status="200"} 1"#
        ), "{body}");
    }

    #[actix_web::test]
    async fn middleware_match_pattern_with_nested_braces() {
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/resource/{id:[0-9]{3}}").to(HttpResponse::Ok))
                .service(web::resource(r"/y/{y:\d{4}}").to(HttpResponse::Ok))
                .service(
                    web::resource(r"/y/{y:\d{4}}/{month:\d{1,2}}")
                        .wrap_fn(|req, srv| {
                            req.extensions_mut().insert(MetricsConfig {
                                cardinality_keep_params: vec!["y".to_string()],
                            });
                            srv.call(req)
                        })
                        .to(HttpResponse::Ok),
                ),
        )
        .await;

        for uri in ["/resource/123", "/y/2025", "/y/2025/12"] {
            let res = call_service(&app, TestRequest::with_uri(uri).to_request()).await;
            assert_eq!(res.status(), StatusCode::OK);
            read_body(res).await;
        }

        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = std::str::from_utf8(&res).unwrap();
        for endpoint in ["/resource/{id}", "/y/{y}", "/y/2025/{month}"] {
            let line = format!(
                r#"actix_web_prom_http_requests_total{{endpoint="{endpoint}",method="GET",status="200"}} 1"#
            );
            assert!(body.contains(&line), "{body}");
        }
    }

    #[actix_web::test]
    async fn middleware_keeps_repeated_parameters_in_scope_order() {
        let prometheus = PrometheusMetricsBuilder::new("api")
            .endpoint("/metrics")
            .build()
            .unwrap();
        let app = init_service(
            App::new().wrap(prometheus).service(
                web::scope(r"/a/{id:\d{2}}")
                    .service(web::resource("/b/{id}").to(HttpResponse::Ok))
                    .service(web::resource(["/old/{id}", "/new/{name}"]).to(HttpResponse::Ok)),
            ),
        )
        .await;

        let cases = [
            ("/a/12/b/345", true, "/a/12/b/345"),
            ("/a/67/b/345", true, "/a/67/b/345"),
            // The alias has only one id capture for two placeholders.
            ("/a/12/new/345", true, r"/a/{id:\\d{2}}/old/{id}"),
            ("/a/12/new/345", false, "/a/{id}/old/{id}"),
        ];
        for (path, keep_id, _) in cases {
            let req = TestRequest::with_uri(path).to_request();
            if keep_id {
                req.extensions_mut().insert(MetricsConfig {
                    cardinality_keep_params: vec!["id".to_string()],
                });
            }
            let res = call_service(&app, req).await;
            assert_eq!(res.status(), StatusCode::OK);
            read_body(res).await;
        }

        let body = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = std::str::from_utf8(&body).unwrap();
        for (_, _, endpoint) in cases {
            let line = format!(
                r#"api_http_requests_total{{endpoint="{endpoint}",method="GET",status="200"}} 1"#
            );
            assert!(body.contains(&line), "{body}");
        }
    }

    #[actix_web::test]
    async fn middleware_ignores_named_captures_inside_route_constraints() {
        let prometheus = PrometheusMetricsBuilder::new("api")
            .endpoint("/metrics")
            .build()
            .unwrap();
        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(
                    web::scope("/org/{slug:(?P<id>[0-9]+)-[a-z]+}")
                        .service(web::resource("/events/{id}").to(HttpResponse::Ok)),
                )
                .service(
                    web::scope("/team/{slug:[a-z]+(?P<id>[0-9]*)}")
                        .service(web::resource("/events/{id}").to(HttpResponse::Ok))
                        .service(
                            web::resource([
                                "/old/{prefix}/{id}",
                                "/pair/{prefix:[a-z]+}{id:[0-9]*}",
                            ])
                            .to(HttpResponse::Ok),
                        ),
                ),
        )
        .await;

        let cases = [
            ("/org/12-test/events/345", "/org/{slug}/events/345"),
            ("/org/12-test/events/234", "/org/{slug}/events/234"),
            ("/org/45-test/events/45", "/org/{slug}/events/45"),
            ("/team/test/events/345", "/team/{slug}/events/345"),
            ("/team/test/pair/word", "/team/{slug}/old/{prefix}/"),
        ];
        for (uri, _) in cases {
            let req = TestRequest::with_uri(uri).to_request();
            req.extensions_mut().insert(MetricsConfig {
                cardinality_keep_params: vec!["id".to_string()],
            });
            let res = call_service(&app, req).await;
            assert_eq!(res.status(), StatusCode::OK);
            read_body(res).await;
        }

        let body = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = std::str::from_utf8(&body).unwrap();
        for (_, endpoint) in cases {
            let line = format!(
                r#"api_http_requests_total{{endpoint="{endpoint}",method="GET",status="200"}} 1"#
            );
            assert!(body.lines().any(|metric| metric == line), "{body}");
        }
    }

    #[actix_web::test]
    async fn middleware_records_errors_returned_before_routing() {
        #[derive(Debug)]
        struct CustomError;

        impl std::fmt::Display for CustomError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("custom error")
            }
        }

        impl actix_web::ResponseError for CustomError {
            fn status_code(&self) -> StatusCode {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }

        let prometheus = PrometheusMetricsBuilder::new("api")
            .mask_unmatched_patterns("UNKNOWN")
            .exclude("/ping")
            .build()
            .unwrap();
        let metrics = prometheus.clone();
        let app = init_service(
            App::new()
                .service(web::resource("/resource/{id:[0-9]+}").to(HttpResponse::Ok))
                .service(web::resource("/nested/{id:[0-9]{3}}").to(HttpResponse::Ok))
                .service(web::resource("/ping").to(HttpResponse::Ok))
                .wrap_fn(|_, _| ready(Err::<ServiceResponse, Error>(CustomError.into())))
                .wrap(prometheus),
        )
        .await;

        for uri in ["/resource/123", "/nested/123", "/not-real", "/ping"] {
            let err = app
                .call(TestRequest::with_uri(uri).to_request())
                .await
                .expect_err("the error must reach outer middleware");
            assert!(err.as_error::<CustomError>().is_some());
        }

        let body = metrics.metrics().unwrap();
        for endpoint in ["/resource/{id}", "/nested/{id}", "UNKNOWN"] {
            let labels = format!(r#"{{endpoint="{endpoint}",method="GET",status="503"}} 1"#);
            assert!(
                body.contains(&format!("api_http_requests_total{labels}")),
                "{body}"
            );
            assert!(
                body.contains(&format!("api_http_request_duration_seconds_count{labels}")),
                "{body}"
            );
        }
        assert!(!body.contains(r#"endpoint="/ping""#), "{body}");
    }

    #[actix_web::test]
    async fn middleware_records_errors_returned_after_routing() {
        let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();
        let metrics = prometheus.clone();
        let app = init_service(
            App::new().wrap(prometheus).service(
                web::resource("/resource/{id}")
                    .wrap_fn(|_, _| {
                        ready(Err::<ServiceResponse, _>(
                            actix_web::error::ErrorUnauthorized("no"),
                        ))
                    })
                    .to(HttpResponse::Ok),
            ),
        )
        .await;

        let res = app
            .call(TestRequest::with_uri("/resource/123").to_request())
            .await;
        assert!(res.is_err());

        let body = metrics.metrics().unwrap();
        assert!(
            body.contains(
                r#"api_http_requests_total{endpoint="/resource/{id}",method="GET",status="401"} 1"#
            ),
            "{body}"
        );
    }

    #[actix_web::test]
    async fn middleware_preserves_response_stored_in_error() {
        let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();
        let metrics = prometheus.clone();
        let app = init_service(
            App::new()
                .service(web::resource("/resource/{id}").to(HttpResponse::Ok))
                .wrap_fn(|_, _| {
                    let response = HttpResponse::Unauthorized().body("log in first");
                    ready(Err::<ServiceResponse, Error>(
                        actix_web::error::InternalError::from_response("no", response).into(),
                    ))
                })
                .wrap(prometheus),
        )
        .await;

        let err = app
            .call(TestRequest::with_uri("/resource/123").to_request())
            .await
            .expect_err("the error must reach outer middleware");
        let res = err.error_response();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let body = actix_web::body::to_bytes(res.into_body()).await.unwrap();
        assert_eq!(body, "log in first");

        let body = metrics.metrics().unwrap();
        assert!(
            body.contains(
                r#"api_http_requests_total{endpoint="/resource/{id}",method="GET",status="401"} 1"#
            ),
            "{body}"
        );
    }

    #[actix_web::test]
    async fn middleware_uses_pattern_of_resource_selected_by_guard() {
        // match_pattern() considers guards only in newer actix-web versions, so compare
        // the label with the pattern that the handler sees.
        async fn pattern(req: actix_web::HttpRequest) -> String {
            req.match_pattern().unwrap()
        }

        let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();
        let metrics = prometheus.clone();
        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(
                    web::resource("/users/{id}")
                        .guard(actix_web::guard::Get())
                        .to(pattern),
                )
                .service(
                    web::resource("/users/{name}")
                        .guard(actix_web::guard::Post())
                        .to(pattern),
                ),
        )
        .await;

        let req = TestRequest::post().uri("/users/bob").to_request();
        let res = call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::OK);
        let expected = String::from_utf8(read_body(res).await.to_vec()).unwrap();

        let body = metrics.metrics().unwrap();
        let line = format!(
            r#"api_http_requests_total{{endpoint="{expected}",method="POST",status="200"}} 1"#
        );
        assert!(body.contains(&line), "{body}");
    }

    #[actix_web::test]
    async fn middleware_records_errors_with_path_normalized_by_outer_middleware() {
        let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();
        let metrics = prometheus.clone();
        let app = init_service(
            App::new()
                .service(web::resource("/resource/{id}").to(HttpResponse::Ok))
                .wrap_fn(|_, _| {
                    ready(Err::<ServiceResponse, _>(
                        actix_web::error::ErrorUnauthorized("no"),
                    ))
                })
                .wrap(prometheus)
                .wrap(actix_web::middleware::NormalizePath::trim()),
        )
        .await;

        let res = app
            .call(TestRequest::with_uri("/resource/123/").to_request())
            .await;
        assert!(res.is_err());

        let body = metrics.metrics().unwrap();
        assert!(
            body.contains(
                r#"api_http_requests_total{endpoint="/resource/{id}",method="GET",status="401"} 1"#
            ),
            "{body}"
        );
    }

    #[actix_web::test]
    async fn middleware_uses_path_rewritten_by_inner_middleware() {
        let prometheus = PrometheusMetricsBuilder::new("api").build().unwrap();
        let metrics = prometheus.clone();
        let app = init_service(
            App::new()
                .service(web::resource("/resource/{id}").to(HttpResponse::Ok))
                .wrap(actix_web::middleware::NormalizePath::trim())
                .wrap(prometheus),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/resource/123/").to_request()).await;
        assert_eq!(res.status(), StatusCode::OK);
        read_body(res).await;

        let body = metrics.metrics().unwrap();
        assert!(
            body.contains(
                r#"api_http_requests_total{endpoint="/resource/{id}",method="GET",status="200"} 1"#
            ),
            "{body}"
        );
    }

    #[actix_web::test]
    async fn middleware_with_mask_unmatched_pattern() {
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .mask_unmatched_patterns("UNKNOWN")
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/resource/{id}").to(HttpResponse::Ok)),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/not-real").to_request()).await;
        assert!(res.status().is_client_error());
        assert_eq!(read_body(res).await, "");

        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = String::from_utf8(res.to_vec()).unwrap();

        assert!(&body.contains(
            &String::from_utf8(web::Bytes::from(
                "actix_web_prom_http_request_duration_seconds_bucket{endpoint=\"UNKNOWN\",method=\"GET\",status=\"404\",le=\"0.005\"} 1"
        ).to_vec()).unwrap()));
        assert!(body.contains(
            &String::from_utf8(
                web::Bytes::from(
                    "actix_web_prom_http_requests_total{endpoint=\"UNKNOWN\",method=\"GET\",status=\"404\"} 1"
                )
                .to_vec()
            )
            .unwrap()
        ));
    }

    #[actix_web::test]
    async fn middleware_with_mixed_params_cardinality() {
        // we want to keep metrics label on the "cheap param" but not on the "expensive" param
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .build()
            .unwrap();

        let app = init_service(
            App::new().wrap(prometheus).service(
                web::resource("/resource/{cheap}/{expensive}")
                    .wrap_fn(|req, srv| {
                        req.extensions_mut().insert::<MetricsConfig>(MetricsConfig {
                            cardinality_keep_params: vec!["cheap".to_string()],
                        });
                        srv.call(req)
                    })
                    .to(|path: web::Path<(String, String)>| async {
                        let (cheap, _expensive) = path.into_inner();
                        if !["foo", "bar"]
                            .map(std::string::ToString::to_string)
                            .contains(&cheap)
                        {
                            return HttpResponse::NotFound().finish();
                        }
                        HttpResponse::Ok().finish()
                    }),
            ),
        )
        .await;

        // first probe to check basic facts
        let res = call_service(
            &app,
            TestRequest::with_uri("/resource/foo/12345").to_request(),
        )
        .await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = String::from_utf8(res.to_vec()).unwrap();
        println!("Body: {body}");
        assert!(&body.contains(
            &String::from_utf8(web::Bytes::from(
                "actix_web_prom_http_request_duration_seconds_bucket{endpoint=\"/resource/foo/{expensive}\",method=\"GET\",status=\"200\",le=\"0.005\"} 1"
        ).to_vec()).unwrap()));
        assert!(body.contains(
            &String::from_utf8(
                web::Bytes::from(
                    "actix_web_prom_http_requests_total{endpoint=\"/resource/foo/{expensive}\",method=\"GET\",status=\"200\"} 1"
                )
                .to_vec()
            )
            .unwrap()
        ));

        // second probe to test 404 behavior
        let res = call_service(
            &app,
            TestRequest::with_uri("/resource/invalid/92945").to_request(),
        )
        .await;
        assert!(res.status() == 404);
        assert_eq!(read_body(res).await, "");

        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = String::from_utf8(res.to_vec()).unwrap();
        println!("Body: {body}");
        assert!(body.contains(
            &String::from_utf8(
                web::Bytes::from(
                    "actix_web_prom_http_requests_total{endpoint=\"/resource/{cheap}/{expensive}\",method=\"GET\",status=\"404\"} 1"
                )
                .to_vec()
            )
            .unwrap()
        ));
    }

    #[actix_web::test]
    async fn middleware_metrics_exposed_with_conflicting_pattern() {
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/{path}").to(HttpResponse::Ok)),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/something").to_request()).await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = String::from_utf8(res.to_vec()).unwrap();
        assert!(&body.contains(
            &String::from_utf8(web::Bytes::from(
                "# HELP actix_web_prom_http_request_duration_seconds HTTP request duration in seconds for all requests"
        ).to_vec()).unwrap()));
    }

    #[actix_web::test]
    async fn middleware_basic_failure() {
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/prometheus")
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/health_check").to(HttpResponse::Ok)),
        )
        .await;

        call_service(&app, TestRequest::with_uri("/health_checkz").to_request()).await;
        let res = call_and_read_body(&app, TestRequest::with_uri("/prometheus").to_request()).await;
        assert!(
            String::from_utf8(res.to_vec()).unwrap().contains(
                &String::from_utf8(
                    web::Bytes::from(
                        "# HELP actix_web_prom_http_requests_total Total number of HTTP requests
# TYPE actix_web_prom_http_requests_total counter
actix_web_prom_http_requests_total{endpoint=\"/health_checkz\",method=\"GET\",status=\"404\"} 1
"
                    )
                    .to_vec()
                )
                .unwrap()
            )
        );
    }

    #[actix_web::test]
    async fn middleware_custom_counter() {
        let counter_opts = Opts::new("counter", "some random counter").namespace("actix_web_prom");
        let counter = IntCounterVec::new(counter_opts, &["endpoint", "method", "status"]).unwrap();

        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .build()
            .unwrap();

        prometheus
            .registry
            .register(Box::new(counter.clone()))
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/health_check").to(HttpResponse::Ok)),
        )
        .await;

        // Verify that 'counter' does not appear in the output before we use it
        call_service(&app, TestRequest::with_uri("/health_check").to_request()).await;
        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        assert!(
            !String::from_utf8(res.to_vec()).unwrap().contains(
                &String::from_utf8(
                    web::Bytes::from(
                        "# HELP actix_web_prom_counter some random counter
# TYPE actix_web_prom_counter counter
actix_web_prom_counter{endpoint=\"endpoint\",method=\"method\",status=\"status\"} 1
"
                    )
                    .to_vec()
                )
                .unwrap()
            )
        );

        // Verify that 'counter' appears after we use it
        counter
            .with_label_values(&["endpoint", "method", "status"])
            .inc();
        counter
            .with_label_values(&["endpoint", "method", "status"])
            .inc();
        call_service(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        assert!(
            String::from_utf8(res.to_vec()).unwrap().contains(
                &String::from_utf8(
                    web::Bytes::from(
                        "# HELP actix_web_prom_counter some random counter
# TYPE actix_web_prom_counter counter
actix_web_prom_counter{endpoint=\"endpoint\",method=\"method\",status=\"status\"} 2
"
                    )
                    .to_vec()
                )
                .unwrap()
            )
        );
    }

    #[actix_web::test]
    async fn middleware_none_endpoint() {
        // Init PrometheusMetrics with none URL
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .build()
            .unwrap();

        let app = init_service(App::new().wrap(prometheus.clone()).service(
            web::resource("/metrics").to(|| async { HttpResponse::Ok().body("not prometheus") }),
        ))
        .await;

        let response =
            call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;

        // Assert app works
        assert_eq!(
            String::from_utf8(response.to_vec()).unwrap(),
            "not prometheus"
        );

        // Assert counter counts
        let mut buffer = Vec::new();
        let encoder = TextEncoder::new();
        let metric_families = prometheus.registry.gather();
        encoder.encode(&metric_families, &mut buffer).unwrap();
        let output = String::from_utf8(buffer).unwrap();

        assert!(output.contains(
            "actix_web_prom_http_requests_total{endpoint=\"/metrics\",method=\"GET\",status=\"200\"} 1"
        ));
    }

    #[actix_web::test]
    async fn middleware_custom_registry_works() {
        // Init Prometheus Registry
        let registry = Registry::new();

        let counter_opts = Opts::new("test_counter", "test counter help");
        let counter = Counter::with_opts(counter_opts).unwrap();
        registry.register(Box::new(counter.clone())).unwrap();

        counter.inc_by(10_f64);

        // Init PrometheusMetrics
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .registry(registry)
            .endpoint("/metrics")
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus.clone())
                .service(web::resource("/test").to(|| async { HttpResponse::Ok().finish() })),
        )
        .await;

        // all http counters are 0 because this is the first http request,
        // so we should get only 10 on test counter
        let response =
            call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = String::from_utf8(response.to_vec()).unwrap();

        let ten_test_counter =
            "# HELP test_counter test counter help\n# TYPE test_counter counter\ntest_counter 10\n";
        assert!(body.contains(ten_test_counter));

        // all http counters are 1 because this is the second http request,
        // plus 10 on test counter
        let response =
            call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let response_string = String::from_utf8(response.to_vec()).unwrap();

        let one_http_counters = "# HELP actix_web_prom_http_requests_total Total number of HTTP requests\n# TYPE actix_web_prom_http_requests_total counter\nactix_web_prom_http_requests_total{endpoint=\"/metrics\",method=\"GET\",status=\"200\"} 1";

        assert!(response_string.contains(ten_test_counter));
        assert!(response_string.contains(one_http_counters));
    }

    #[actix_web::test]
    async fn middleware_const_labels() {
        let mut labels = HashMap::new();
        labels.insert("label1".to_string(), "value1".to_string());
        labels.insert("label2".to_string(), "value2".to_string());
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .const_labels(labels)
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/health_check").to(HttpResponse::Ok)),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/health_check").to_request()).await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = String::from_utf8(res.to_vec()).unwrap();
        assert!(&body.contains(
            &String::from_utf8(web::Bytes::from(
                "# HELP actix_web_prom_http_request_duration_seconds HTTP request duration in seconds for all requests
# TYPE actix_web_prom_http_request_duration_seconds histogram
actix_web_prom_http_request_duration_seconds_bucket{endpoint=\"/health_check\",label1=\"value1\",label2=\"value2\",method=\"GET\",status=\"200\",le=\"0.005\"} 1
"
        ).to_vec()).unwrap()));
        assert!(body.contains(
            &String::from_utf8(
                web::Bytes::from(
                    "# HELP actix_web_prom_http_requests_total Total number of HTTP requests
# TYPE actix_web_prom_http_requests_total counter
actix_web_prom_http_requests_total{endpoint=\"/health_check\",label1=\"value1\",label2=\"value2\",method=\"GET\",status=\"200\"} 1
"
                )
                .to_vec()
            )
            .unwrap()
        ));
    }

    #[actix_web::test]
    async fn middleware_legacy_histogram_name() {
        let name = "http_requests_duration_seconds";
        let current = ActixMetricsConfiguration::default().http_request_duration_seconds_name(name);
        #[expect(deprecated, reason = "Test both spellings of the histogram setter")]
        let legacy = ActixMetricsConfiguration::default().http_requests_duration_seconds_name(name);

        for config in [current, legacy] {
            let prometheus = PrometheusMetricsBuilder::new("api")
                .endpoint("/metrics")
                .metrics_configuration(config)
                .build()
                .unwrap();
            let app = init_service(
                App::new()
                    .wrap(prometheus)
                    .service(web::resource("/health").to(HttpResponse::Ok)),
            )
            .await;

            call_and_read_body(&app, TestRequest::with_uri("/health").to_request()).await;
            let res =
                call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
            let body = std::str::from_utf8(&res).unwrap();
            assert!(body.contains("api_http_requests_duration_seconds_bucket{"));
            assert!(body.contains("api_http_requests_duration_seconds_sum{"));
            assert!(body.contains("api_http_requests_duration_seconds_count{"));
            assert!(!body.contains("api_http_request_duration_seconds"));
            assert!(body.contains("api_http_requests_total{"));
        }
    }

    #[actix_web::test]
    async fn middleware_metrics_configuration() {
        let metrics_config = ActixMetricsConfiguration::default()
            .http_request_duration_seconds_name("my_http_request_duration")
            .http_requests_total_name("my_http_requests_total");

        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .metrics_configuration(metrics_config)
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/health_check").to(HttpResponse::Ok)),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/health_check").to_request()).await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
        let body = String::from_utf8(res.to_vec()).unwrap();
        assert!(&body.contains(
            &String::from_utf8(web::Bytes::from(
                "# HELP actix_web_prom_my_http_request_duration HTTP request duration in seconds for all requests
# TYPE actix_web_prom_my_http_request_duration histogram
actix_web_prom_my_http_request_duration_bucket{endpoint=\"/health_check\",method=\"GET\",status=\"200\",le=\"0.005\"} 1
"
        ).to_vec()).unwrap()));
        assert!(
            body.contains(
                &String::from_utf8(
                    web::Bytes::from(
                        "# HELP actix_web_prom_my_http_requests_total Total number of HTTP requests
# TYPE actix_web_prom_my_http_requests_total counter
actix_web_prom_my_http_requests_total{endpoint=\"/health_check\",method=\"GET\",status=\"200\"} 1
"
                    )
                    .to_vec()
                )
                .unwrap()
            )
        );
    }

    #[test]
    fn compat_with_non_boxed_middleware() {
        let _app = App::new()
            .wrap(PrometheusMetricsBuilder::new("").build().unwrap())
            .wrap(actix_web::middleware::Logger::default())
            .route("", web::to(|| async { "" }));

        let _app = App::new()
            .wrap(actix_web::middleware::Logger::default())
            .wrap(PrometheusMetricsBuilder::new("").build().unwrap())
            .route("", web::to(|| async { "" }));

        let _scope = Scope::new("")
            .wrap(PrometheusMetricsBuilder::new("").build().unwrap())
            .route("", web::to(|| async { "" }));

        let _resource = Resource::new("")
            .wrap(PrometheusMetricsBuilder::new("").build().unwrap())
            .route(web::to(|| async { "" }));
    }

    #[actix_web::test]
    async fn middleware_excludes() {
        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .endpoint("/metrics")
            .exclude("/ping")
            .exclude_regex("/readyz/.*")
            .exclude_status(StatusCode::NOT_FOUND)
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/health_check").to(HttpResponse::Ok))
                .service(web::resource("/ping").to(HttpResponse::Ok))
                .service(web::resource("/readyz/{subsystem}").to(HttpResponse::Ok)),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/health_check").to_request()).await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_service(&app, TestRequest::with_uri("/ping").to_request()).await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_service(&app, TestRequest::with_uri("/readyz/database").to_request()).await;
        assert!(res.status().is_success());
        assert_eq!(read_body(res).await, "");

        let res = call_service(&app, TestRequest::with_uri("/notfound").to_request()).await;
        assert!(res.status().is_client_error());
        assert_eq!(read_body(res).await, "");

        let res = call_service(&app, TestRequest::with_uri("/metrics").to_request()).await;
        assert_eq!(
            res.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = String::from_utf8(read_body(res).await.to_vec()).unwrap();
        assert!(
            &body.contains(
                &String::from_utf8(
                    web::Bytes::from(
                        "# HELP actix_web_prom_http_requests_total Total number of HTTP requests
# TYPE actix_web_prom_http_requests_total counter
actix_web_prom_http_requests_total{endpoint=\"/health_check\",method=\"GET\",status=\"200\"} 1
"
                    )
                    .to_vec()
                )
                .unwrap()
            )
        );

        assert!(!&body.contains("endpoint=\"/ping\""));
        assert!(!&body.contains("endpoint=\"/readyz"));
        assert!(!body.contains("endpoint=\"/notfound"));
    }

    #[actix_web::test]
    async fn middleware_metrics_encoding_failure_returns_500() {
        // A custom Collector that returns a nameless MetricFamily, which causes
        // TextEncoder::encode to fail via check_metric_family. This exercises
        // the error path in metrics() to verify we return 500 rather than panic.
        struct BrokenCollector;

        impl prometheus::core::Collector for BrokenCollector {
            fn desc(&self) -> Vec<&prometheus::core::Desc> {
                vec![]
            }

            fn collect(&self) -> Vec<prometheus::proto::MetricFamily> {
                // A MetricFamily with no name triggers check_metric_family to fail
                let mut mf = prometheus::proto::MetricFamily::default();
                let mut metric = prometheus::proto::Metric::default();
                metric.set_gauge(prometheus::proto::Gauge::default());
                mf.set_metric(vec![metric]);
                // Intentionally omit setting the name so it remains empty
                vec![mf]
            }
        }

        let registry = Registry::new();
        registry.register(Box::new(BrokenCollector)).unwrap();

        let prometheus = PrometheusMetricsBuilder::new("actix_web_prom")
            .registry(registry)
            .endpoint("/metrics")
            .build()
            .unwrap();

        let app = init_service(
            App::new()
                .wrap(prometheus)
                .service(web::resource("/test").to(|| async { HttpResponse::Ok().finish() })),
        )
        .await;

        let res = call_service(&app, TestRequest::with_uri("/metrics").to_request()).await;
        assert_eq!(
            res.status(),
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            res.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert!(read_body(res).await.is_empty());
    }
}
