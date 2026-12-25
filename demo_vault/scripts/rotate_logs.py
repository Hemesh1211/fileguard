"""Sample maintenance script tracked by FileGuard."""
def rotate(max_bytes: int = 10_000_000) -> str:
    return f'Rotation threshold set to {max_bytes} bytes'
