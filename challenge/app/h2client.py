import socket

import h2.config
import h2.connection
import h2.events


def h2_request(host, port, method, path, headers=None, body=b"", timeout=10,
               authority=None):
    """Minimal h2c prior-knowledge client. Returns (status, headers, body)."""
    config = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
    conn = h2.connection.H2Connection(config=config)
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())

        stream_id = conn.get_next_available_stream_id()
        hdrs = [
            (":method", method),
            (":path", path),
            (":scheme", "http"),
            (":authority", authority or f"{host}:{port}"),
        ]
        if headers:
            for k, v in headers.items():
                hdrs.append((k.lower(), v))
        if body and not any(k == "content-length" for k, _ in hdrs):
            hdrs.append(("content-length", str(len(body))))

        conn.send_headers(stream_id, hdrs, end_stream=(len(body) == 0))
        if body:
            max_frame = conn.max_outbound_frame_size
            for offset in range(0, len(body), max_frame):
                part = body[offset:offset + max_frame]
                last = offset + max_frame >= len(body)
                conn.send_data(stream_id, part, end_stream=last)
                sock.sendall(conn.data_to_send())
        else:
            sock.sendall(conn.data_to_send())

        status = None
        resp_headers = []
        resp_body = b""
        ended = False
        while not ended:
            data = sock.recv(65535)
            if not data:
                break
            events = conn.receive_data(data)
            for event in events:
                if isinstance(event, h2.events.ResponseReceived):
                    for k, v in event.headers:
                        if k == ":status":
                            status = int(v)
                        elif not k.startswith(":"):
                            resp_headers.append((k, v))
                elif isinstance(event, h2.events.DataReceived):
                    resp_body += event.data
                    conn.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id
                    )
                elif isinstance(event, h2.events.StreamEnded):
                    ended = True
                elif isinstance(event, h2.events.StreamReset):
                    ended = True
            out = conn.data_to_send()
            if out:
                sock.sendall(out)

        return status, resp_headers, resp_body
    finally:
        sock.close()
