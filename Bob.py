import sys
import socket


def check_sum(data: bytes) -> int:
    total = 0
    for byte in data:
        total += byte
    return (~total) & 0xFF  # one's complement, truncated to 1 byte

def build_ack(seq_num):
    cs = check_sum(bytes([seq_num]))
    return bytes([seq_num, cs])

def verify_checksum(pkt):
    # Packet layout: [seq_num: 1B] [checksum: 1B] [payload: 62B]
    if len(pkt) < 2:
        return False
    received_checksum = pkt[1]
    payload = pkt[2:].rstrip(b'\x00')  # strip null padding before checking
    total = sum(payload) & 0xFF
    # one's complement sum of data + checksum should equal 0xFF if valid
    return (total + received_checksum) & 0xFF == 0xFF

def main():
    if len(sys.argv) != 2:
        sys.stderr.write("Usage: python3 Bob.py <rcvPort>\n")
        sys.exit(1)

    port = int(sys.argv[1])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('', port))

    buffer = b''
    expected_seq = 0
    last_ack_pkt = None

    while True:
        try:
            pkt, addr = sock.recvfrom(64)
        except socket.timeout:
            continue

        # verify checksum. if corrupted: continue
        if not verify_checksum(pkt):
            continue

        seq_num = pkt[0]
        # if not expected sequence number: resnd last ack
        if seq_num != expected_seq:
            if last_ack_pkt:
                sock.sendto(last_ack_pkt, addr)
            continue

        # if expected sequence number: add to buffer, ack, update sequence number
        payload = pkt[2:].rstrip(b'\x00')  # strip null padding
        buffer += payload
        ack_pkt = build_ack(seq_num)
        sock.sendto(ack_pkt, addr)
        last_ack_pkt = ack_pkt
        expected_seq = (expected_seq + 1) % 8

        # print to sdout if message complete
        while b'\n' in buffer:
            line, buffer = buffer.split(b'\n', 1)
            print(line.decode('ascii'), flush=True)


if __name__ == '__main__':
    main()
