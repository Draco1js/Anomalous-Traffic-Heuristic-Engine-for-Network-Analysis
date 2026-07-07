import math

import pandas as pd

from ml.feature_engineering.feature_schema import MODEL_FEATURES
from ml.feature_engineering.selection import FeatureSelectionState, fit_transform_features, transform_features


def test_feature_selection_drops_missing_constant_and_correlated_columns_deterministically() -> None:
    frame = pd.DataFrame(
        {
            "connection_count": [1, 2, 3, 4, 5],
            "unique_destination_ip_count": [10, 20, 30, 40, 50],
            "unique_destination_port_count": [1, 1, 2, 2, 3],
            "unique_service_count": [1, None, None, None, None],
            "failed_connection_count": [0, 1, 0, 1, 0],
            "failed_connection_ratio": [0.0, 0.25, 0.0, 0.25, 0.0],
            "rejected_connection_ratio": [0.0, 0.0, 0.25, 0.25, 0.0],
            "short_connection_ratio": [0.5, 0.25, 0.75, 0.25, 0.5],
            "zero_response_ratio": [0.0, 0.25, 0.5, 0.25, 0.0],
            "total_origin_bytes": [100, 200, 300, 400, 500],
            "total_response_bytes": [50, 60, 70, 80, 90],
            "total_bytes": [150, 260, 370, 480, 590],
            "outbound_inbound_byte_ratio": [2.0, 3.0, 4.0, 5.0, 6.0],
            "mean_connection_duration": [1, 2, 3, 4, 5],
            "maximum_connection_duration": [2, 3, 4, 5, 6],
            "mean_interarrival_time": [0, 1, 2, 3, 4],
            "interarrival_coefficient_of_variation": [0.0, 0.1, 0.2, 0.3, 0.4],
            "dns_query_count": [0, 1, 1, 2, 2],
            "unique_dns_query_count": [0, 1, 1, 1, 2],
            "nxdomain_ratio": [0.0, 0.0, 0.5, 0.5, 1.0],
            "mean_dns_query_length": [0, 10, 12, 14, 16],
            "maximum_dns_query_length": [0, 10, 12, 14, 16],
            "mean_dns_query_entropy": [0.0, 2.0, 2.5, 3.0, 3.5],
            "maximum_dns_query_entropy": [0.0, 2.0, 2.5, 3.0, 3.5],
            "txt_query_ratio": [0.0, 0.0, 0.5, 0.5, 1.0],
            "dns_to_connection_ratio": [0.0, 0.5, 0.33, 0.5, 0.4],
            "http_event_count": [1, 1, 1, 1, 1],
            "weird_event_count": [0, 0, 1, 1, 2],
        }
    )

    transformed, state = fit_transform_features(frame)

    assert "unique_service_count" in state.dropped_missing
    assert "http_event_count" in state.dropped_constant
    assert "unique_destination_ip_count" in state.dropped_correlated
    assert "connection_count" in state.selected_features
    assert "unique_destination_ip_count" not in state.selected_features
    assert transformed.columns.tolist() == state.selected_features
    assert state.selected_features == [feature for feature in MODEL_FEATURES if feature in state.selected_features]


def test_feature_selection_fill_values_come_from_training_data() -> None:
    frame = pd.DataFrame(
        {
            "connection_count": [1.0, None, 3.0, 4.0, 5.0],
            "failed_connection_count": [0.0, 1.0, None, 1.0, 0.0],
        }
    )

    transformed, state = fit_transform_features(frame)

    assert state.fill_values["connection_count"] == 3.5
    assert state.fill_values["failed_connection_count"] == 0.5
    assert transformed["connection_count"].iloc[1] == math.log1p(3.5)


def test_transform_features_replays_state_without_refitting() -> None:
    training = pd.DataFrame(
        {
            "connection_count": [1, 2, 3, 4, 5],
            "failed_connection_count": [0, 1, 0, 1, 0],
            "dns_query_count": [0, 1, 2, 3, 4],
        }
    )
    _, state = fit_transform_features(training)
    inference = pd.DataFrame(
        {
            "connection_count": [10],
            "unknown_extra_column": [999],
        }
    )

    transformed = transform_features(inference, state)

    assert transformed.columns.tolist() == state.selected_features
    assert "unknown_extra_column" not in transformed.columns
    assert set(transformed.columns) == set(state.selected_features)
    if "failed_connection_count" in transformed.columns:
        assert transformed["failed_connection_count"].iloc[0] == math.log1p(state.fill_values["failed_connection_count"])


def test_feature_selection_state_round_trips_as_json_payload() -> None:
    _, state = fit_transform_features(pd.DataFrame({"connection_count": [1, 2, 3], "dns_query_count": [0, 1, 2]}))

    restored = FeatureSelectionState.from_dict(state.to_dict())

    assert restored == state
