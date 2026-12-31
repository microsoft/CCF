The HTTP/1.1 parser now keeps headers with an empty value as separate headers, rather than joining their name onto the following header, and counts them towards `max_headers_count`.
Chunked trailers are now discarded, rather than being merged into the headers of the same or the next request on the connection.
