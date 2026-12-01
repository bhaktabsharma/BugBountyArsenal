from rapidfuzz import fuzz


class ResponseDiff:
    @staticmethod
    def body_similarity(t1: str, t2: str) -> float:
        if not t1 and not t2:
            return 1.0
        if not t1 or not t2:
            return 0.0
        return fuzz.token_sort_ratio(t1, t2) / 100.0

    @staticmethod
    def length_ratio(t1: str, t2: str) -> float:
        l1, l2 = len(t1), len(t2)
        if l1 == 0 and l2 == 0:
            return 1.0
        if l1 == 0 or l2 == 0:
            return 0.0
        return min(l1, l2) / max(l1, l2)
