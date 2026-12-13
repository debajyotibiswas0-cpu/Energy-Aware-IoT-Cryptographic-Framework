"""Independent statistical verification for experiment reporting."""

import math
import re

from collections.abc import Mapping
from functools import lru_cache

from scipy.stats import t


INTEGER_PATTERN = re.compile(r"[+-]?[0-9]+")

NUMBER_PATTERN = re.compile(
    r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)"
    r"(?:[eE][+-]?[0-9]+)?"
)

RELATIVE_TOLERANCE = 1e-10
ABSOLUTE_TOLERANCE = 1e-15

STATISTICAL_COUNT_FIELDS = (
    "total_trials",
    "valid_trials",
    "excluded_trials",
)


def parse_integer(
    value,
    name,
    *,
    minimum=None,
    maximum=None,
):
    """Parse an integer without accepting Boolean or fractional values."""

    if isinstance(value, bool):

        raise ValueError(
            "Boolean is not an integer: " + name
        )

    if isinstance(value, int):

        result = value

    elif (
        isinstance(value, str)
        and INTEGER_PATTERN.fullmatch(value)
    ):

        result = int(value)

    else:

        raise ValueError(
            "Invalid integer: " + name
        )

    if minimum is not None and result < minimum:

        raise ValueError(
            "Integer below minimum: " + name
        )

    if maximum is not None and result > maximum:

        raise ValueError(
            "Integer above maximum: " + name
        )

    return result


def parse_number(
    value,
    name,
    *,
    allow_missing=False,
    minimum=None,
    maximum=None,
):
    """Parse a finite numerical observation or an explicit missing value."""

    if value is None or value == "":

        if allow_missing:
            return None

        raise ValueError(
            "Missing numerical observation: " + name
        )

    if isinstance(value, bool):

        raise ValueError(
            "Boolean is not numerical: " + name
        )

    if isinstance(value, (int, float)):

        result = float(value)

    elif (
        isinstance(value, str)
        and NUMBER_PATTERN.fullmatch(value)
    ):

        result = float(value)

    else:

        raise ValueError(
            "Invalid numerical observation: " + name
        )

    if not math.isfinite(result):

        raise ValueError(
            "Nonfinite numerical observation: " + name
        )

    if minimum is not None and result < minimum:

        raise ValueError(
            "Numerical observation below minimum: " + name
        )

    if maximum is not None and result > maximum:

        raise ValueError(
            "Numerical observation above maximum: " + name
        )

    return result


def parse_boolean(
    value,
    name,
    *,
    allow_missing=False,
):
    """Parse Boolean values written by the experiment CSV writers."""

    if value is None or value == "":

        if allow_missing:
            return None

        raise ValueError(
            "Missing Boolean observation: " + name
        )

    if type(value) is bool:
        return value

    if isinstance(value, str):

        if value == "True":
            return True

        if value == "False":
            return False

    raise ValueError(
        "Invalid Boolean observation: " + name
    )


def validate_significance_level(value):
    """Validate a finite significance level strictly between zero and one."""

    alpha = parse_number(
        value,
        "significance_level",
    )

    if not 0.0 < alpha < 1.0:

        raise ValueError(
            "Significance level must be between zero and one"
        )

    return alpha


def confidence_interval_fields(
    significance_level,
    *,
    decimal_separator="_",
):
    """Support the existing fleet and controlled recovery conventions."""

    alpha = validate_significance_level(
        significance_level
    )

    if decimal_separator not in ("_", "p"):

        raise ValueError(
            "Unsupported confidence label convention"
        )

    label = format(
        100.0 * (1.0 - alpha),
        ".12g",
    ).replace(".", decimal_separator)

    return (
        "ci_{}_lower".format(label),
        "ci_{}_upper".format(label),
    )


def require_close(
    observed,
    expected,
    name,
    *,
    relative_tolerance=RELATIVE_TOLERANCE,
    absolute_tolerance=ABSOLUTE_TOLERANCE,
):
    """Reject inconsistent numerical values without imputing missing data."""

    if observed is None or expected is None:

        if observed is not None or expected is not None:

            raise ValueError(
                "Missing-value mismatch: " + name
            )

        return

    observed = parse_number(
        observed,
        name + " observed",
    )

    expected = parse_number(
        expected,
        name + " expected",
    )

    relative_tolerance = parse_number(
        relative_tolerance,
        "relative_tolerance",
        minimum=0.0,
    )

    absolute_tolerance = parse_number(
        absolute_tolerance,
        "absolute_tolerance",
        minimum=0.0,
    )

    if not math.isclose(
        observed,
        expected,
        rel_tol=relative_tolerance,
        abs_tol=absolute_tolerance,
    ):

        raise ValueError(
            "Numerical mismatch for {}: "
            "observed={!r}, expected={!r}".format(
                name,
                observed,
                expected,
            )
        )


@lru_cache(maxsize=512)
def _student_critical_value(alpha, degrees_of_freedom):

    probability = 1.0 - alpha / 2.0

    if not 0.0 < probability < 1.0:

        raise ValueError(
            "Unrepresentable Student t quantile"
        )

    critical = float(
        t.ppf(
            probability,
            df=degrees_of_freedom,
        )
    )

    if not math.isfinite(critical) or critical <= 0.0:

        raise ValueError(
            "Invalid Student t critical value"
        )

    return critical


def compute_statistics(
    observations,
    *,
    significance_level=0.01,
    decimal_separator="_",
    allow_missing=False,
    include_extrema=False,
):
    """Independently recompute trial-level descriptive statistics.

    Missing observations are excluded only when explicitly permitted.
    Sample variance uses n-1 degrees of freedom.
    Confidence intervals are not clipped to metric bounds.
    """

    alpha = validate_significance_level(
        significance_level
    )

    lower_field, upper_field = confidence_interval_fields(
        alpha,
        decimal_separator=decimal_separator,
    )

    observations = list(observations)

    if not observations:

        raise ValueError(
            "Statistical observation collection is empty"
        )

    values = []

    for index, value in enumerate(observations):

        parsed = parse_number(
            value,
            "observation {}".format(index),
            allow_missing=allow_missing,
        )

        if parsed is not None:
            values.append(parsed)

    total = len(observations)
    n = len(values)

    average = None
    sample_sd = None
    standard_error = None
    lower = None
    upper = None
    minimum = None
    maximum = None
    zero_variance = None

    if n > 0:

        minimum = min(values)
        maximum = max(values)

        # Preserve exact constant observations.
        if minimum == maximum:

            average = minimum

        else:

            average = math.fsum(values) / n

    if n > 1:

        if minimum == maximum:

            sample_sd = 0.0

        else:

            deviations = [
                value - average
                for value in values
            ]

            squared_deviations = math.fsum(
                deviation * deviation
                for deviation in deviations
            )

            correction = (
                math.fsum(deviations) ** 2 / n
            )

            corrected_sum = (
                squared_deviations - correction
            )

            if corrected_sum < 0.0:

                if not math.isclose(
                    squared_deviations,
                    correction,
                    rel_tol=1e-14,
                    abs_tol=0.0,
                ):

                    raise ArithmeticError(
                        "Negative corrected variance"
                    )

                corrected_sum = 0.0

            sample_sd = math.sqrt(
                corrected_sum / (n - 1)
            )

            if sample_sd == 0.0:

                raise ArithmeticError(
                    "Nonconstant observations produced zero variance"
                )

        standard_error = (
            sample_sd / math.sqrt(n)
        )

        critical = _student_critical_value(
            alpha,
            n - 1,
        )

        margin = critical * standard_error

        lower = average - margin
        upper = average + margin

        zero_variance = sample_sd == 0.0

    result = {
        "total_trials": total,
        "valid_trials": n,
        "excluded_trials": total - n,
        "mean": average,
        "standard_deviation": sample_sd,
        "standard_error": standard_error,
        lower_field: lower,
        upper_field: upper,
    }

    if include_extrema:

        result.update({
            "minimum": minimum,
            "maximum": maximum,
            "zero_variance": zero_variance,
        })

    for name, value in result.items():

        if isinstance(value, float):

            if not math.isfinite(value):

                raise ArithmeticError(
                    "Nonfinite computed statistic: " + name
                )

    return result


def verify_summary_statistics(
    recorded,
    observations,
    *,
    significance_level=0.01,
    decimal_separator="_",
    allow_missing=False,
    include_extrema=False,
    context="summary",
):
    """Compare recorded statistics against independent recomputation."""

    if not isinstance(recorded, Mapping):

        raise TypeError(
            "Recorded summary must be a mapping"
        )

    expected = compute_statistics(
        observations,
        significance_level=significance_level,
        decimal_separator=decimal_separator,
        allow_missing=allow_missing,
        include_extrema=include_extrema,
    )

    for field, expected_value in expected.items():

        name = "{}: {}".format(context, field)

        if field not in recorded:

            raise ValueError(
                "Missing summary field: " + name
            )

        raw = recorded[field]

        if field in STATISTICAL_COUNT_FIELDS:

            observed = parse_integer(
                raw,
                name,
                minimum=0,
            )

            if observed != expected_value:

                raise ValueError(
                    "Statistical count mismatch: " + name
                )

        elif field == "zero_variance":

            observed = parse_boolean(
                raw,
                name,
                allow_missing=True,
            )

            if observed is not expected_value:

                raise ValueError(
                    "Zero-variance flag mismatch: " + name
                )

        else:

            observed = parse_number(
                raw,
                name,
                allow_missing=True,
            )

            if (
                field in (
                    "standard_deviation",
                    "standard_error",
                )
                and observed is not None
            ):

                if observed < 0.0:

                    raise ValueError(
                        "Negative dispersion statistic: " + name
                    )

                if expected_value == 0.0 and observed != 0.0:

                    raise ValueError(
                        "Artificial nonzero dispersion: " + name
                    )

                if expected_value not in (None, 0.0) and observed == 0.0:

                    raise ValueError(
                        "Unexpected zero dispersion: " + name
                    )

            require_close(
                observed,
                expected_value,
                name,
            )

    return expected


def index_unique_records(
    records,
    *,
    identity_fields,
    context="records",
):
    """Index records by complete, unique observation identities."""

    identity_fields = tuple(identity_fields)

    if (
        not identity_fields
        or len(set(identity_fields)) != len(identity_fields)
        or any(
            not isinstance(field, str) or not field
            for field in identity_fields
        )
    ):

        raise ValueError(
            "Invalid identity field specification"
        )

    indexed = {}

    for row in records:

        if not isinstance(row, Mapping):

            raise TypeError(
                "Invalid record: " + context
            )

        if not set(identity_fields).issubset(row):

            raise ValueError(
                "Incomplete record identity: " + context
            )

        identity = tuple(
            row[field]
            for field in identity_fields
        )

        if any(
            value is None or value == ""
            for value in identity
        ):

            raise ValueError(
                "Undefined record identity: " + context
            )

        for value in identity:

            if type(value) not in (str, int, float, bool):

                raise ValueError(
                    "Invalid record identity type: " + context
                )

            if isinstance(value, float) and not math.isfinite(value):

                raise ValueError(
                    "Nonfinite record identity: " + context
                )

        if identity in indexed:

            raise ValueError(
                "Duplicate record identity in {}: {!r}".format(
                    context,
                    identity,
                )
            )

        indexed[identity] = row

    if not indexed:

        raise ValueError(
            "Empty record collection: " + context
        )

    return indexed


def verify_seed_coverage(
    records,
    *,
    expected_seeds,
    seed_field="seed",
    context="trials",
):
    """Require exactly one observation for every recorded trial seed."""

    expected = tuple(
        parse_integer(
            seed,
            "expected seed",
            minimum=0,
        )
        for seed in expected_seeds
    )

    if not expected or len(set(expected)) != len(expected):

        raise ValueError(
            "Invalid expected seed schedule"
        )

    indexed = {}

    for row in records:

        if not isinstance(row, Mapping):

            raise TypeError(
                "Invalid trial record: " + context
            )

        if seed_field not in row:

            raise ValueError(
                "Missing trial seed: " + context
            )

        seed = parse_integer(
            row[seed_field],
            seed_field,
            minimum=0,
        )

        if seed in indexed:

            raise ValueError(
                "Duplicate trial seed in {}: {}".format(
                    context,
                    seed,
                )
            )

        indexed[seed] = row

    expected_set = set(expected)
    observed_set = set(indexed)

    if observed_set != expected_set:

        raise ValueError(
            "Seed coverage mismatch in {}; "
            "missing={}, unexpected={}".format(
                context,
                sorted(expected_set - observed_set),
                sorted(observed_set - expected_set),
            )
        )

    return {
        seed: indexed[seed]
        for seed in expected
    }
