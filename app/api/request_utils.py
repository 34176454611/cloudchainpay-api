from fastapi import HTTPException, Request


async def read_limited_body(request: Request, limit_bytes: int, error_code: str) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > limit_bytes:
                raise HTTPException(status_code=413, detail={"code": error_code})
        except ValueError as exc:
            raise HTTPException(status_code=400, detail={"code": "INVALID_CONTENT_LENGTH"}) from exc

    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit_bytes:
            raise HTTPException(status_code=413, detail={"code": error_code})
        body.extend(chunk)
    return bytes(body)
