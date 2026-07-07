from __future__ import annotations

IDENTIFIER_COLUMNS = [
    "run_id",
    "window_start",
    "window_end",
    "source_ip",
]

CONNECTION_FEATURES = [
    "connection_count",
    "unique_destination_ip_count",
    "unique_destination_port_count",
    "unique_service_count",
    "failed_connection_count",
    "failed_connection_ratio",
    "rejected_connection_ratio",
    "short_connection_ratio",
    "zero_response_ratio",
    "total_origin_bytes",
    "total_response_bytes",
    "total_bytes",
    "outbound_inbound_byte_ratio",
    "mean_connection_duration",
    "maximum_connection_duration",
    "mean_interarrival_time",
    "interarrival_coefficient_of_variation",
]

DNS_FEATURES = [
    "dns_query_count",
    "unique_dns_query_count",
    "nxdomain_ratio",
    "mean_dns_query_length",
    "maximum_dns_query_length",
    "mean_dns_query_entropy",
    "maximum_dns_query_entropy",
    "txt_query_ratio",
    "dns_to_connection_ratio",
]

MODEL_FEATURES = [
    *CONNECTION_FEATURES,
    *DNS_FEATURES,
    "http_event_count",
    "weird_event_count",
]

LOG1P_FEATURES = [
    "connection_count",
    "unique_destination_ip_count",
    "unique_destination_port_count",
    "unique_service_count",
    "failed_connection_count",
    "total_origin_bytes",
    "total_response_bytes",
    "total_bytes",
    "mean_connection_duration",
    "maximum_connection_duration",
    "mean_interarrival_time",
    "dns_query_count",
    "unique_dns_query_count",
    "mean_dns_query_length",
    "maximum_dns_query_length",
    "mean_dns_query_entropy",
    "maximum_dns_query_entropy",
    "http_event_count",
    "weird_event_count",
]
