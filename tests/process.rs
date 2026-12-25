//! These tests use a separate process because they register global metrics.

#![cfg(feature = "process")]

use actix_web::test::{TestRequest, call_and_read_body, init_service};
use actix_web::{App, HttpResponse, web};
use actix_web_prom::PrometheusMetricsBuilder;

#[actix_web::test]
async fn middleware_scrapes_default_registry_once() {
    let counter = prometheus::register_int_counter!("jobs_total", "Completed jobs").unwrap();
    counter.inc();
    let metrics = PrometheusMetricsBuilder::new("api")
        .registry(prometheus::default_registry().clone())
        .endpoint("/metrics")
        .build()
        .unwrap();
    let app = init_service(
        App::new()
            .wrap(metrics)
            .route("/health", web::get().to(HttpResponse::Ok)),
    )
    .await;

    call_and_read_body(&app, TestRequest::with_uri("/health").to_request()).await;
    let body = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
    let body = std::str::from_utf8(&body).unwrap();
    for prefix in [
        "# HELP jobs_total ",
        "# TYPE jobs_total ",
        "jobs_total 1",
        "# TYPE api_http_requests_total ",
        "api_http_requests_total{",
        "# TYPE api_http_request_duration_seconds ",
        "api_http_request_duration_seconds_count{",
        #[cfg(target_os = "linux")]
        "process_start_time_seconds ",
    ] {
        let count = body.lines().filter(|line| line.starts_with(prefix)).count();
        assert_eq!(count, 1, "{prefix}\n{body}");
    }
}

#[actix_web::test]
async fn handler_keeps_custom_registry_separate() {
    let global = prometheus::register_int_counter!("global_total", "Global count").unwrap();
    global.inc();
    let registry = prometheus::Registry::new();
    let threads = prometheus::IntGauge::new("process_threads", "Custom thread count").unwrap();
    threads.set(42);
    registry.register(Box::new(threads)).unwrap();
    let metrics = PrometheusMetricsBuilder::new("api")
        .registry(registry)
        .build()
        .unwrap();
    let app = init_service(App::new().route("/metrics", web::get().to(metrics.handler()))).await;

    let body = call_and_read_body(&app, TestRequest::with_uri("/metrics").to_request()).await;
    let body = std::str::from_utf8(&body).unwrap();
    assert!(!body.contains("global_total"), "{body}");
    assert!(body.contains("process_threads 42\n"), "{body}");
    assert_eq!(body.matches("# TYPE process_threads ").count(), 1, "{body}");
    #[cfg(target_os = "linux")]
    assert_eq!(
        body.matches("\nprocess_start_time_seconds ").count(),
        1,
        "{body}"
    );
}
