package k8snetwork

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Hubble answers with messages of protocol buffers. This reads the few fields the
// graph needs, under the numbers in Cilium's flow.proto and observer.proto, and
// skips all others.

var errMessage = errors.New("not a message of Hubble")

type field struct {
	n uint64 // of a number
	b []byte // of a text or a message
}

// message has the fields of a message by number, each as often as it came.
type message map[uint64][]field

func readMessage(b []byte) (message, error) {
	m := message{}
	next := func() (uint64, bool) {
		v, n := binary.Uvarint(b)
		if n <= 0 {
			return 0, false
		}
		b = b[n:]
		return v, true
	}
	for len(b) > 0 {
		key, ok := next()
		no := key >> 3
		if !ok || no == 0 {
			return nil, errMessage
		}
		switch key & 7 {
		case 0:
			v, ok := next()
			if !ok {
				return nil, errMessage
			}
			m[no] = append(m[no], field{n: v})
		case 1, 5: // of a fixed size, which none of our fields is
			size := map[uint64]int{1: 8, 5: 4}[key&7]
			if len(b) < size {
				return nil, errMessage
			}
			b = b[size:]
		case 2:
			size, ok := next()
			if !ok || size > uint64(len(b)) {
				return nil, errMessage
			}
			m[no] = append(m[no], field{b: b[:size]})
			b = b[size:]
		default:
			return nil, errMessage
		}
	}
	return m, nil
}

func (m message) last(no uint64) (field, bool) {
	all := m[no]
	if len(all) == 0 {
		return field{}, false
	}
	return all[len(all)-1], true
}

func (m message) number(no uint64) int64 {
	f, _ := m.last(no)
	return int64(min(f.n, math.MaxInt64))
}

func (m message) text(no uint64) string {
	f, _ := m.last(no)
	return strings.ToValidUTF8(string(f.b), "\uFFFD")
}

func (m message) texts(no uint64) []string {
	out := make([]string, 0, len(m[no]))
	for _, f := range m[no] {
		out = append(out, strings.ToValidUTF8(string(f.b), "\uFFFD"))
	}
	return out
}

// inner reads the messages in a field. A field that is not there has none.
func (m message) inner(no uint64) (out []message, err error) {
	for _, f := range m[no] {
		one, err := readMessage(f.b)
		if err != nil {
			return nil, err
		}
		out = append(out, one)
	}
	return out, nil
}

func put(b []byte, no uint64, v uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(b, no<<3), v)
}

func putBytes[T []byte | string](b []byte, no uint64, v T) []byte {
	b = binary.AppendUvarint(b, no<<3|2)
	return append(binary.AppendUvarint(b, uint64(len(v))), v...)
}

// flowFields are what Hubble is asked for: about a third of a whole flow.
var flowFields = []string{"time", "verdict", "drop_reason", "drop_reason_desc", "IP", "l4", "source", "destination", "node_name",
	"source_names", "destination_names", "l7", "is_reply", "source_service", "destination_service", "egress_denied_by", "ingress_denied_by"}

// askForFlows is the request for the latest flows, from and to one namespace when
// it is given.
func askForFlows(n uint64, namespace string) []byte {
	b := put(nil, 1, n)
	if namespace != "" {
		b = putBytes(b, 6, putBytes(nil, 2, namespace+"/")) // from it
		b = putBytes(b, 6, putBytes(nil, 4, namespace+"/")) // or to it
	}
	var mask []byte
	for _, f := range flowFields {
		mask = putBytes(mask, 1, f)
	}
	return putBytes(b, 10, mask)
}

// end is one side of a flow.
type end struct {
	namespace, pod         string
	workload, workloadKind string // when Cilium knows it
	reserved               string // what Cilium calls something that is no pod, such as world or host
	ip                     string
	names                  []string // in DNS
	service                string   // the Service that was called
	labels                 []string
}

type flow struct {
	time     int64 // in milliseconds
	dropped  bool
	reason   string // why it was dropped
	reply    bool
	protocol string
	port     int64
	from, to end
	deniedBy []string
	http     bool
	httpCode int64
}

var protocols = map[uint64]string{1: "TCP", 2: "UDP", 3: "ICMPv4", 4: "ICMPv6", 5: "SCTP", 6: "VRRP", 7: "IGMP"}

// flowOf reads an answer: a flow, or how many events Hubble lost.
func flowOf(b []byte) (f *flow, lost int64, err error) {
	answer, err := readMessage(b)
	if err != nil {
		return nil, 0, err
	}
	part := func(m message, no uint64) message {
		all, failed := m.inner(no)
		if failed != nil {
			err = failed
		}
		if len(all) == 0 {
			return nil
		}
		return all[len(all)-1]
	}
	raw, ok := answer.last(1)
	if !ok || raw.b == nil {
		return nil, part(answer, 3).number(2), err
	}
	m, err := readMessage(raw.b)
	if err != nil {
		return nil, 0, err
	}
	f = &flow{dropped: m.number(2) == 2}
	if at := part(m, 1); at != nil {
		f.time = at.number(1)*1000 + at.number(2)/1e6
	}
	ip, l4 := part(m, 5), part(m, 6)
	for _, no := range []uint64{1, 2, 5, 3, 4, 6, 7} {
		if p, there := l4.last(no); there && p.b != nil {
			f.protocol = protocols[no]
			if no <= 2 || no == 5 {
				f.port = part(l4, no).number(2)
			}
			break
		}
	}
	read := func(no, address, names, service uint64) end {
		m2, of := part(m, no), part(m, service)
		e := end{namespace: m2.text(3), pod: m2.text(5), ip: ip.text(address), names: m.texts(names), labels: m2.texts(4), service: of.text(1)}
		if all, failed := m2.inner(6); failed != nil {
			err = failed
		} else if len(all) > 0 && all[0].text(1) != "" {
			e.workload, e.workloadKind = all[0].text(1), all[0].text(2)
		}
		if ns := of.text(2); e.service != "" && ns != "" {
			e.service = ns + "/" + e.service
		}
		for _, l := range e.labels {
			if name, ok := strings.CutPrefix(l, "reserved:"); ok && e.pod == "" {
				e.reserved = name
				break
			}
		}
		return e
	}
	f.from, f.to = read(8, 1, 13, 20), read(9, 2, 14, 21)
	for _, no := range []uint64{21004, 21005} {
		all, failed := m.inner(no)
		if failed != nil {
			err = failed
		}
		for _, p := range all {
			name := p.text(1)
			if ns := p.text(2); ns != "" {
				name = ns + "/" + name
			}
			if name != "" {
				f.deniedBy = append(f.deniedBy, name)
			}
		}
	}
	if f.dropped {
		code := m.number(25)
		if code == 0 {
			code = m.number(3)
		}
		f.reason = reasonOf(code)
	}
	f.reply = part(m, 26).number(1) != 0
	if h := part(part(m, 15), 101); h != nil {
		f.http, f.httpCode = true, h.number(1)
	}
	return f, 0, err
}

// reasonOf makes Cilium's name for a reason readable.
func reasonOf(code int64) string {
	name := dropReasons[code]
	if name == "" {
		return fmt.Sprintf("Drop reason %d", code)
	}
	return name[:1] + strings.ReplaceAll(strings.ToLower(name[1:]), "_", " ")
}

var dropReasons = map[int64]string{
	0: "DROP_REASON_UNKNOWN", 130: "INVALID_SOURCE_MAC", 131: "INVALID_DESTINATION_MAC", 132: "INVALID_SOURCE_IP",
	133: "POLICY_DENIED", 134: "INVALID_PACKET_DROPPED", 135: "CT_TRUNCATED_OR_INVALID_HEADER", 136: "CT_MISSING_TCP_ACK_FLAG",
	137: "CT_UNKNOWN_L4_PROTOCOL", 138: "CT_CANNOT_CREATE_ENTRY_FROM_PACKET", 139: "UNSUPPORTED_L3_PROTOCOL", 140: "MISSED_TAIL_CALL",
	141: "ERROR_WRITING_TO_PACKET", 142: "UNKNOWN_L4_PROTOCOL", 143: "UNKNOWN_ICMPV4_CODE", 144: "UNKNOWN_ICMPV4_TYPE",
	145: "UNKNOWN_ICMPV6_CODE", 146: "UNKNOWN_ICMPV6_TYPE", 147: "ERROR_RETRIEVING_TUNNEL_KEY", 148: "ERROR_RETRIEVING_TUNNEL_OPTIONS",
	149: "INVALID_GENEVE_OPTION", 150: "UNKNOWN_L3_TARGET_ADDRESS", 151: "STALE_OR_UNROUTABLE_IP", 152: "NO_MATCHING_LOCAL_CONTAINER_FOUND",
	153: "ERROR_WHILE_CORRECTING_L3_CHECKSUM", 154: "ERROR_WHILE_CORRECTING_L4_CHECKSUM", 155: "CT_MAP_INSERTION_FAILED", 156: "INVALID_IPV6_EXTENSION_HEADER",
	157: "IP_FRAGMENTATION_NOT_SUPPORTED", 158: "SERVICE_BACKEND_NOT_FOUND", 160: "NO_TUNNEL_OR_ENCAPSULATION_ENDPOINT", 161: "FAILED_TO_INSERT_INTO_PROXYMAP",
	162: "REACHED_EDT_RATE_LIMITING_DROP_HORIZON", 163: "UNKNOWN_CONNECTION_TRACKING_STATE", 164: "LOCAL_HOST_IS_UNREACHABLE", 165: "NO_CONFIGURATION_AVAILABLE_TO_PERFORM_POLICY_DECISION",
	166: "UNSUPPORTED_L2_PROTOCOL", 167: "NO_MAPPING_FOR_NAT_MASQUERADE", 168: "UNSUPPORTED_PROTOCOL_FOR_NAT_MASQUERADE", 169: "FIB_LOOKUP_FAILED",
	170: "ENCAPSULATION_TRAFFIC_IS_PROHIBITED", 171: "INVALID_IDENTITY", 172: "UNKNOWN_SENDER", 173: "NAT_NOT_NEEDED",
	174: "IS_A_CLUSTERIP", 175: "FIRST_LOGICAL_DATAGRAM_FRAGMENT_NOT_FOUND", 176: "FORBIDDEN_ICMPV6_MESSAGE", 177: "DENIED_BY_LB_SRC_RANGE_CHECK",
	178: "SOCKET_LOOKUP_FAILED", 179: "SOCKET_ASSIGN_FAILED", 180: "PROXY_REDIRECTION_NOT_SUPPORTED_FOR_PROTOCOL", 181: "POLICY_DENY",
	182: "VLAN_FILTERED", 183: "INVALID_VNI", 184: "INVALID_TC_BUFFER", 185: "NO_SID",
	186: "MISSING_SRV6_STATE", 187: "NAT46", 188: "NAT64", 189: "AUTH_REQUIRED",
	190: "CT_NO_MAP_FOUND", 191: "SNAT_NO_MAP_FOUND", 192: "INVALID_CLUSTER_ID", 193: "UNSUPPORTED_PROTOCOL_FOR_DSR_ENCAP",
	194: "NO_EGRESS_GATEWAY", 195: "UNENCRYPTED_TRAFFIC", 196: "TTL_EXCEEDED", 197: "NO_NODE_ID",
	198: "DROP_RATE_LIMITED", 199: "IGMP_HANDLED", 200: "IGMP_SUBSCRIBED", 201: "MULTICAST_HANDLED",
	202: "DROP_HOST_NOT_READY", 203: "DROP_EP_NOT_READY", 204: "DROP_NO_EGRESS_IP", 205: "DROP_PUNT_PROXY",
	207: "DROP_FRAG_NOT_FOUND_WORLD",
}
