import sys
import socket
from collections import deque
import time

queue = deque()
base = 0  # sequence number of the oldest unacknowledged packet.
last_seq_num = -1  # sequence number of the last packet sent.
WINDOW_SIZE = 4
window = []  # stores packets currently in the window, for retransmission
timer_start = None

for line in sys.stdin:
    queue.append(line)

def build_packet():
    global last_seq_num

    if not queue:
        return None

    # Accumulate up to 62 bytes from the front of the queue
    payload = b''
    while queue and len(payload) < 62:
        needed = 62 - len(payload)
        line_bytes = queue[0].encode('ascii')
        if len(line_bytes) <= needed:
            payload += line_bytes
            queue.popleft()
        else:
            # Line is too long to fit entirely; take what fits and put the rest back
            payload += line_bytes[:needed]
            queue[0] = line_bytes[needed:].decode('ascii')
            break

    #calculate check sum
    this_checksum = check_sum(payload)

    #assign sequence number to packet
    last_seq_num += 1
    if last_seq_num > 7:
        last_seq_num = 0
    this_seq_num = last_seq_num

    # Packet layout: [seq_num: 1B] [checksum: 1B] [payload: 62B] = 64 bytes total
    payload = payload.ljust(62, b'\x00')  # pad to exactly 62 bytes
    packet = bytes([this_seq_num, this_checksum]) + payload
    return packet



def check_sum(data: bytes) -> int:
    total = 0
    for byte in data:
        total += byte
    total = (~total) & 0xFF  # one's complement, truncated to 1 byte
    return total


def verify_ack_checksum(ack: bytes) -> bool:
    # ACK layout: [seq_num: 1B] [checksum: 1B]
    if len(ack) < 2:
        return False
    seq_num = ack[0]
    received_checksum = ack[1]
    return (seq_num + received_checksum) & 0xFF == 0xFF


def main():
    global base, timer_start

    if len(sys.argv) != 2:
        sys.stderr.write("Usage: python3 Alice.py <unreliNetPort>\n")
        sys.exit(1)

    unrli_port = int(sys.argv[1])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.005)  # 5ms timeout

    while queue or window:  # continue until all data is sent and acknowledged
        # 1. Send new packets to fill window
        #    → for each sent, if timer not running, start it: timer_start = time.time()
        # fill window with new packets as long as there is space and data
        while len(window) < WINDOW_SIZE and queue:
            pkt = build_packet()
            sock.sendto(pkt, ('127.0.0.1', unrli_port))
            window.append(pkt)
            if timer_start is None:       # start timer on first send
                timer_start = time.time()

        try:
            # 2. Try recvfrom with a short socket timeout (e.g. 5ms)
            ack, addr = sock.recvfrom(64)
            #    → if valid ACK and advances base:
            if verify_ack_checksum(ack):
                ack_seq_num = ack[0]
                # check if ACK advances the base (not a duplicate of already-ACKed packet)
                # number of packets ACKed = (ack_seq_num - base + 8) % 8 + 1
                pkts_acked = (ack_seq_num - base) % 8 + 1
                if pkts_acked <= len(window):  # valid ACK within window
                    for _ in range(pkts_acked):
                        window.pop(0)
                    base = (ack_seq_num + 1) % 8
                    if window:
                        timer_start = time.time()
                    else:
                        timer_start = None
        except socket.timeout:
            pass  # no ACK received within timeout

        # 3. Check if time.time() - timer_start > 0.05 (50ms):
        if timer_start and (time.time() - timer_start > 0.05):
            for pkt in window:
                sock.sendto(pkt, ('127.0.0.1', unrli_port))
            timer_start = time.time()  # reset timer after retransmission

    sock.close()


if __name__ == '__main__':
    main()
