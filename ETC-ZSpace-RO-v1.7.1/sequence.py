"""Sequence evidence in file order. Never equate a counter gap with physical loss."""

MOD = 1 << 32
EDGE = 1 << 16


def assess(rows):
    # Rows contain (sequence, part, log ns, Header ns). Epochs end on ambiguous resets.
    result = dict(
        duplicate_count=0,
        backward_count=0,
        suspected_resets=0,
        wraps=0,
        reordered_count=0,
        ambiguous_count=0,
        gap_count=0,
        missing_sequences=0,
        gap_examples=[],
        other_examples=[],
        sequence_bits=32,
        interpretation="驱动序号缺口，不能据此断言物理丢帧。",
    )
    if not rows:
        return {"state": "no_eddy_observations", "gap_count": None, "missing_sequences": None}
    result.update(state="observed", first_sequence=rows[0][0], last_sequence=rows[-1][0])

    def boundary(i):
        seq, part, log, msg = rows[i]
        return dict(
            frame_index=i, sequence=seq, part=part, log_time_ns=str(log), message_time_ns=str(msg)
        )

    def mark(key, i):
        result[key] += 1
        if len(result["other_examples"]) < 10:
            result["other_examples"].append(dict(kind=key, before=boundary(i - 1), after=boundary(i)))

    def finish():
        # Sort observed unique sequence numbers within an epoch so late arrivals fill holes.
        prior = None
        for current in sorted(seen):
            if prior is not None and current - prior > 1:
                missing = current - prior - 1
                result["gap_count"] += 1
                result["missing_sequences"] += missing
                if len(result["gap_examples"]) < 10:
                    result["gap_examples"].append(
                        dict(
                            before=boundary(seen[prior]),
                            after=boundary(seen[current]),
                            first_missing=(prior + 1) % MOD,
                            last_missing=(current - 1) % MOD,
                            missing=missing,
                        )
                    )
            prior = current

    seen = {rows[0][0]: 0}
    high = rows[0][0]
    for i in range(1, len(rows)):
        seq = rows[i][0]
        prev = rows[i - 1][0]
        value = high - high % MOD + seq
        if high % MOD >= MOD - EDGE and seq < EDGE and value < high:
            value += MOD
            mark("wraps", i)
        elif high >= MOD and high % MOD < EDGE and seq >= MOD - EDGE:
            value -= MOD
        if seq < prev and not (prev >= MOD - EDGE and seq < EDGE):
            result["backward_count"] += 1
        follows = i + 2 < len(rows) and rows[i + 1][0] == seq + 1 and rows[i + 2][0] == seq + 2
        if value < high and seq <= 1 and high - value > 2 and follows:
            mark("suspected_resets", i)
        elif value in seen:
            mark("duplicate_count", i)
            continue
        elif value < high and (
            value >= next(iter(seen))
            or (high - value <= 32 and i + 1 < len(rows) and rows[i + 1][0] == (high + 1) % MOD)
        ):
            mark("reordered_count", i)
            seen[value] = i
            continue
        elif value < high or value - high >= MOD // 2:
            mark("ambiguous_count", i)
        else:
            seen[value] = i
            high = value
            continue
        finish()
        seen = {seq: i}
        high = seq
    finish()
    if result["missing_sequences"] >= 2**53:
        result["missing_sequences"] = str(result["missing_sequences"])
    return result
