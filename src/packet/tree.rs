//! The tree of a GTP-U message: its header, its extension headers and its
//! information elements, by the names of TS 29.281 and TS 38.415.

use std::net::IpAddr;

use oxirush_utils::tree::{self, ErrorKind, Members, Read, Reading, Refused, Tree, Value};

use crate::{
    Cause, DownlinkPduSessionInformation, ExtensionHeader, ExtensionHeaderType, InformationElement,
    InformationElementType, MessageType, OwnedExtensionHeader, OwnedPacket,
    OwnedPduSessionContainer, Packet, PduSessionContainer, UnknownNewIes,
    UplinkPduSessionInformation, UplinkTimeStamps,
};

/// The members of a message.
const MESSAGE: &[&str] = &["message", "header", "ies", "t-pdu"];
/// The members of its header.
const HEADER: &[&str] = &[
    "TEID",
    "Sequence Number",
    "N-PDU Number",
    "Extension Headers",
];
/// The members that an extension header may have: the name of its type
/// with its value, the crate's `legacy_type`, or the type and the octets of
/// one of no variant.
const EXTENSION_HEADER: &[&str] = &[
    "UDP Port",
    "PDU Session Container",
    "PDCP PDU Number",
    "Long PDCP PDU Number",
    "Service Class Indicator",
    "RAN Container",
    "Xw RAN Container",
    "NR RAN Container",
    "PDU Set Information Container",
    "legacy_type",
    "type",
    "octets",
];
/// The members of DL PDU SESSION INFORMATION (TS 38.415 figure 5.5.2.1-1),
/// but for the flags that say which follow.
const DOWNLINK: &[&str] = &[
    "PDU Type",
    "RQI",
    "QoS Flow Identifier",
    "PPI",
    "DL Sending Time Stamp",
    "DL QFI Sequence Number",
    "DL MBS QFI Sequence Number",
    "BSSize",
    "TTNB",
];
/// The members of UL PDU SESSION INFORMATION (figure 5.5.2.2-1), but for the
/// flags that say which follow; `New IE Flags` and `octets` hold the new
/// IEs that the crate does not decode.
const UPLINK: &[&str] = &[
    "PDU Type",
    "QoS Flow Identifier",
    "DL Sending Time Stamp Repeated",
    "DL Received Time Stamp",
    "UL Sending Time Stamp",
    "DL Delay Result",
    "UL Delay Result",
    "UL QFI Sequence Number",
    "N3/N9 Delay Result",
    "D1 UL PDCP Delay Result Ind",
    "UL Congestion Information",
    "DL Congestion Information",
    "UL Available Bitrate",
    "DL Available Bitrate",
    "New IE Flags",
    "octets",
];
/// The members of a container of another PDU type.
const OTHER_CONTAINER: &[&str] = &["PDU Type", "octets"];
/// The members of a Private Extension (TS 29.281 §8.6).
const PRIVATE_EXTENSION: &[&str] = &["Extension Identifier", "Extension Value"];
/// The member of an information element that the crate keeps as received.
const OCTETS: &[&str] = &["octets"];

/// The kinds of message that go by their name.
const MESSAGES: &[MessageType] = &[
    MessageType::ECHO_REQUEST,
    MessageType::ECHO_RESPONSE,
    MessageType::ERROR_INDICATION,
    MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION,
    MessageType::TUNNEL_STATUS,
    MessageType::END_MARKER,
    MessageType::G_PDU,
];

/// The information elements that go by their name, in the order of their
/// types.
const ELEMENTS: &[InformationElementType] = &[
    InformationElementType::CAUSE,
    InformationElementType::RECOVERY,
    InformationElementType::TEID_DATA_I,
    InformationElementType::GTP_U_PEER_ADDRESS,
    InformationElementType::EXTENSION_HEADER_TYPE_LIST,
    InformationElementType::GTP_U_TUNNEL_STATUS_INFORMATION,
    InformationElementType::RECOVERY_TIME_STAMP,
    InformationElementType::PRIVATE_EXTENSION,
];

/// The extension header types that go by their name in an Extension Header
/// Type List: the others, the older values of two types among them, go by
/// their number.
const TYPES: &[ExtensionHeaderType] = &[
    ExtensionHeaderType::LONG_PDCP_PDU_NUMBER,
    ExtensionHeaderType::PDU_SET_INFORMATION_CONTAINER,
    ExtensionHeaderType::SERVICE_CLASS_INDICATOR,
    ExtensionHeaderType::UDP_PORT,
    ExtensionHeaderType::RAN_CONTAINER,
    ExtensionHeaderType::XW_RAN_CONTAINER,
    ExtensionHeaderType::NR_RAN_CONTAINER,
    ExtensionHeaderType::PDU_SESSION_CONTAINER,
    ExtensionHeaderType::PDCP_PDU_NUMBER,
];

/// The causes that go by their name.
const CAUSES: &[Cause] = &[
    Cause::REQUEST_ACCEPTED,
    Cause::NON_EXISTENT,
    Cause::INVALID_MESSAGE_FORMAT,
    Cause::VERSION_NOT_SUPPORTED,
    Cause::NO_RESOURCES_AVAILABLE,
    Cause::SERVICE_NOT_SUPPORTED,
    Cause::MANDATORY_IE_INCORRECT,
    Cause::MANDATORY_IE_MISSING,
    Cause::OPTIONAL_IE_INCORRECT,
    Cause::SYSTEM_FAILURE,
    Cause::UNKNOWN_MANDATORY_EXTENSION_HEADER,
];

/// The member of `ies` of an information element of type N that has no
/// name: its number.
const NUMBERS: [&str; 256] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99", "100", "101", "102", "103", "104", "105", "106", "107", "108", "109", "110",
    "111", "112", "113", "114", "115", "116", "117", "118", "119", "120", "121", "122", "123",
    "124", "125", "126", "127", "128", "129", "130", "131", "132", "133", "134", "135", "136",
    "137", "138", "139", "140", "141", "142", "143", "144", "145", "146", "147", "148", "149",
    "150", "151", "152", "153", "154", "155", "156", "157", "158", "159", "160", "161", "162",
    "163", "164", "165", "166", "167", "168", "169", "170", "171", "172", "173", "174", "175",
    "176", "177", "178", "179", "180", "181", "182", "183", "184", "185", "186", "187", "188",
    "189", "190", "191", "192", "193", "194", "195", "196", "197", "198", "199", "200", "201",
    "202", "203", "204", "205", "206", "207", "208", "209", "210", "211", "212", "213", "214",
    "215", "216", "217", "218", "219", "220", "221", "222", "223", "224", "225", "226", "227",
    "228", "229", "230", "231", "232", "233", "234", "235", "236", "237", "238", "239", "240",
    "241", "242", "243", "244", "245", "246", "247", "248", "249", "250", "251", "252", "253",
    "254", "255",
];

/// `{"message": NAME, "header": {"TEID": ..., ...}, "ies": {...}}`, or
/// `"t-pdu"` in place of `"ies"` for a G-PDU.
///
/// - `message` is the name of the kind (TS 29.281 table 6.1-1), or the
///   number of a kind that has none.
/// - `header` has the `TEID`, the `Sequence Number` and the `N-PDU Number`
///   where the message has them, and its `Extension Headers`, a list in
///   their order, where it has some. The E, S and PN flags and the Length
///   are the encoder's.
/// - An extension header is `{NAME: VALUE}` by the name of its type, and
///   one of no variant `{"type": N, "octets": HEX}`. A Long PDCP PDU Number
///   and a PDU Set Information Container of the older type have the member
///   `"legacy_type": true`. A PDU Session Container has the members of
///   TS 38.415 figures 5.5.2.1-1 and 5.5.2.2-1, from `PDU Type` on, but for
///   the flags that say which follow; one of another PDU type is
///   `{"PDU Type": N, "octets": HEX}`, its octets from its first one on.
/// - `ies` is a map of the information elements, by the names of table
///   8.1-1, each once, in the ascending order of their types: the Private
///   Extension is a list of `{"Extension Identifier": N, "Extension Value":
///   HEX}`, and an element that the crate keeps as received is
///   `{"octets": HEX}`, under its name or, for a type that has none, its
///   number. Elements that do not decode, or that are out of that order or
///   repeated, are `{"octets": HEX}` whole.
/// - `t-pdu` is the payload of a G-PDU in hexadecimal.
///
/// A message and its tree hold the same: each makes the other again, and
/// a tree that [`Packet::encode`] would refuse is refused. Read from a
/// tree, a member that is left out is absent, false or empty, but for
/// `message`, `header` and the `TEID`; the information elements are written
/// in the order of their types.
#[cfg_attr(docsrs, doc(cfg(feature = "tree")))]
impl Tree for Packet<'_> {
    const NAME: &'static str = "GTP-U message";

    fn to_tree(&self) -> Value {
        let mut members = Members::new();
        members.put(
            "message",
            match self.message_type.name() {
                Some(name) => tree::text(name),
                None => tree::unsigned(self.message_type.0.into()),
            },
        );
        members.put("header", header_tree(self));
        if self.message_type == MessageType::G_PDU {
            members.put("t-pdu", tree::octets(&self.payload));
        } else {
            members.put("ies", elements_tree(&self.payload));
        }
        members.finish()
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        let read = reading.members(value, MESSAGE)?;
        let message_type = reading.member(&read, "message", read_kind)?;
        let mut packet = reading.member(&read, "header", |value, reading| {
            read_header(value, reading, message_type)
        })?;
        let has = |reading: &mut Reading, name| reading.optional(&read, name, |_, _| Ok(()));
        if message_type == MessageType::G_PDU {
            if has(reading, "ies")?.is_some() {
                let why = "a G-PDU has no information elements (TS 29.281 §7.1): its payload \
                           is its t-pdu";
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            packet.payload = (reading.optional(&read, "t-pdu", octets)?)
                .unwrap_or_default()
                .into();
        } else {
            if has(reading, "t-pdu")?.is_some() {
                let why = "only a G-PDU has a t-pdu: another message has ies";
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            packet.payload = (reading.optional(&read, "ies", read_elements)?)
                .unwrap_or_default()
                .into();
        }
        if let Err(error) = packet.encoded_len() {
            return Err(reading.refuse(ErrorKind::Value, error.to_string()));
        }
        Ok(packet)
    }
}

/// The header of `packet`.
fn header_tree(packet: &Packet<'_>) -> Value {
    let mut members = Members::new();
    members.put("TEID", tree::unsigned(packet.teid.into()));
    let sequence = packet
        .sequence
        .map(|sequence| tree::unsigned(sequence.into()));
    members.put_optional("Sequence Number", sequence);
    let number = packet
        .n_pdu_number
        .map(|number| tree::unsigned(number.into()));
    members.put_optional("N-PDU Number", number);
    if !packet.extension_headers.is_empty() {
        let headers = packet
            .extension_headers
            .iter()
            .map(|header| extension_tree(&header));
        members.put("Extension Headers", Value::Array(headers.collect()));
    }
    members.finish()
}

/// A message of kind `message_type`, without payload, with the header that
/// `value` writes.
fn read_header(
    value: &Value,
    reading: &mut Reading,
    message_type: MessageType,
) -> Result<OwnedPacket, Refused> {
    let read = reading.members(value, HEADER)?;
    let mut packet = Packet::new(
        message_type,
        number(&read, reading, "TEID", u32::MAX.into())? as u32,
        Vec::new(),
    );
    packet.sequence =
        optional_number(&read, reading, "Sequence Number", 0xffff)?.map(|sequence| sequence as u16);
    packet.n_pdu_number =
        optional_number(&read, reading, "N-PDU Number", 0xff)?.map(|number| number as u8);
    packet.extension_headers =
        (reading.optional(&read, "Extension Headers", |value, reading| {
            reading.list(value, read_extension)
        })?)
        .unwrap_or_default()
        .into();
    Ok(packet)
}

/// The name of the type of `header`, which has a variant.
fn name_of(header: &ExtensionHeader<'_>) -> &'static str {
    header
        .kind()
        .name()
        .expect("a type of a variant has a name")
}

fn extension_tree(header: &ExtensionHeader<'_>) -> Value {
    let mut members = Members::new();
    match header {
        ExtensionHeader::UdpPort(port) => {
            members.put(name_of(header), tree::unsigned((*port).into()))
        }
        ExtensionHeader::PduSessionContainer(container) => {
            members.put(name_of(header), container_tree(container))
        }
        ExtensionHeader::PdcpPduNumber(number) => {
            members.put(name_of(header), tree::unsigned((*number).into()))
        }
        ExtensionHeader::LongPdcpPduNumber {
            number,
            legacy_type,
        } => {
            members.put(name_of(header), tree::unsigned((*number).into()));
            if *legacy_type {
                members.put("legacy_type", Value::Bool(true));
            }
        }
        ExtensionHeader::ServiceClassIndicator(indicator) => {
            members.put(name_of(header), tree::unsigned((*indicator).into()))
        }
        ExtensionHeader::RanContainer(content)
        | ExtensionHeader::XwRanContainer(content)
        | ExtensionHeader::NrRanContainer(content) => {
            members.put(name_of(header), tree::octets(content))
        }
        ExtensionHeader::PduSetInformationContainer {
            content,
            legacy_type,
        } => {
            members.put(name_of(header), tree::octets(content));
            if *legacy_type {
                members.put("legacy_type", Value::Bool(true));
            }
        }
        ExtensionHeader::Other { kind, content } => {
            members.put("type", tree::unsigned(kind.0.into()));
            members.put("octets", tree::octets(content));
        }
    }
    members.finish()
}

fn read_extension(value: &Value, reading: &mut Reading) -> Result<OwnedExtensionHeader, Refused> {
    let read = reading.members(value, EXTENSION_HEADER)?;
    let mut written = Vec::new();
    for name in EXTENSION_HEADER {
        if reading.optional(&read, name, |_, _| Ok(()))?.is_some() {
            written.push(*name);
        }
    }
    let legacy_type = flag(&read, reading, "legacy_type")?;
    let header = match written.as_slice() {
        ["type", "octets"] | ["type"] => {
            let kind = number(&read, reading, "type", 255)? as u8;
            let kind = ExtensionHeaderType(kind);
            if kind.0 == 0 || ExtensionHeader::TYPES.contains(&kind) {
                let why = match kind.name() {
                    Some(name) => {
                        format!("type {:#04x} is the {name}, which goes by its name", kind.0)
                    }
                    None => "type 0 ends the extension headers".to_string(),
                };
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            let content = (reading.optional(&read, "octets", octets)?).unwrap_or_default();
            ExtensionHeader::Other {
                kind,
                content: content.into(),
            }
        }
        [name] | [name, "legacy_type"] => {
            let name = *name;
            let legacy = matches!(
                name,
                "Long PDCP PDU Number" | "PDU Set Information Container"
            );
            if legacy_type && !legacy {
                let why = format!(
                    "the {name} has one type: legacy_type is for the Long PDCP \
                                   PDU Number and the PDU Set Information Container"
                );
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            match name {
                "UDP Port" => {
                    ExtensionHeader::UdpPort(number(&read, reading, name, 0xffff)? as u16)
                }
                "PDU Session Container" => ExtensionHeader::PduSessionContainer(reading.member(
                    &read,
                    name,
                    read_container,
                )?),
                "PDCP PDU Number" => {
                    ExtensionHeader::PdcpPduNumber(number(&read, reading, name, 0xffff)? as u16)
                }
                "Long PDCP PDU Number" => ExtensionHeader::LongPdcpPduNumber {
                    number: number(&read, reading, name, (1 << 18) - 1)? as u32,
                    legacy_type,
                },
                "Service Class Indicator" => {
                    ExtensionHeader::ServiceClassIndicator(number(&read, reading, name, 255)? as u8)
                }
                "RAN Container" => {
                    ExtensionHeader::RanContainer(reading.member(&read, name, octets)?.into())
                }
                "Xw RAN Container" => {
                    ExtensionHeader::XwRanContainer(reading.member(&read, name, octets)?.into())
                }
                "NR RAN Container" => {
                    ExtensionHeader::NrRanContainer(reading.member(&read, name, octets)?.into())
                }
                "PDU Set Information Container" => ExtensionHeader::PduSetInformationContainer {
                    content: reading.member(&read, name, octets)?.into(),
                    legacy_type,
                },
                _ => return Err(one_header(reading)),
            }
        }
        _ => return Err(one_header(reading)),
    };
    Ok(header)
}

/// The refusal of an extension header that does not write one header.
fn one_header(reading: &mut Reading) -> Refused {
    let why = format!(
        "an extension header is one of {}, with its value, or a type with its octets",
        EXTENSION_HEADER[..9].join(", ")
    );
    reading.refuse(ErrorKind::Value, why)
}

fn container_tree(container: &PduSessionContainer<'_>) -> Value {
    let mut members = Members::new();
    let put = |members: &mut Members, name, value: Option<u64>| {
        members.put_optional(name, value.map(tree::unsigned));
    };
    match container {
        PduSessionContainer::Downlink(information) => {
            members.put("PDU Type", tree::unsigned(0));
            if information.rqi {
                members.put("RQI", Value::Bool(true));
            }
            members.put(
                "QoS Flow Identifier",
                tree::unsigned(information.qfi.into()),
            );
            put(&mut members, "PPI", information.ppi.map(u64::from));
            put(
                &mut members,
                "DL Sending Time Stamp",
                information.dl_sending_time_stamp,
            );
            let sequence = information.dl_qfi_sequence_number.map(u64::from);
            put(&mut members, "DL QFI Sequence Number", sequence);
            let sequence = information.dl_mbs_qfi_sequence_number.map(u64::from);
            put(&mut members, "DL MBS QFI Sequence Number", sequence);
            put(
                &mut members,
                "BSSize",
                information.burst_size.map(u64::from),
            );
            put(
                &mut members,
                "TTNB",
                information.time_to_next_burst.map(u64::from),
            );
        }
        PduSessionContainer::Uplink(information) => {
            members.put("PDU Type", tree::unsigned(1));
            members.put(
                "QoS Flow Identifier",
                tree::unsigned(information.qfi.into()),
            );
            if let Some(stamps) = information.time_stamps {
                put(
                    &mut members,
                    "DL Sending Time Stamp Repeated",
                    Some(stamps.dl_sending_repeated),
                );
                put(
                    &mut members,
                    "DL Received Time Stamp",
                    Some(stamps.dl_received),
                );
                put(
                    &mut members,
                    "UL Sending Time Stamp",
                    Some(stamps.ul_sending),
                );
            }
            put(
                &mut members,
                "DL Delay Result",
                information.dl_delay_result.map(u64::from),
            );
            put(
                &mut members,
                "UL Delay Result",
                information.ul_delay_result.map(u64::from),
            );
            let sequence = information.ul_qfi_sequence_number.map(u64::from);
            put(&mut members, "UL QFI Sequence Number", sequence);
            put(
                &mut members,
                "N3/N9 Delay Result",
                information.n3_n9_delay_result.map(u64::from),
            );
            let ind = information.d1_ul_pdcp_delay_result_ind.map(Value::Bool);
            members.put_optional("D1 UL PDCP Delay Result Ind", ind);
            let congestion = information.ul_congestion_information.map(u64::from);
            put(&mut members, "UL Congestion Information", congestion);
            let congestion = information.dl_congestion_information.map(u64::from);
            put(&mut members, "DL Congestion Information", congestion);
            put(
                &mut members,
                "UL Available Bitrate",
                information.ul_available_bitrate.map(u64::from),
            );
            put(
                &mut members,
                "DL Available Bitrate",
                information.dl_available_bitrate.map(u64::from),
            );
            if let Some(unknown) = &information.unknown_new_ies {
                members.put("New IE Flags", tree::octets(&unknown.flags));
                members.put("octets", tree::octets(&unknown.content));
            }
        }
        PduSessionContainer::Other(content) => {
            let pdu_type = content.first().map_or(0, |first| first >> 4);
            members.put("PDU Type", tree::unsigned(pdu_type.into()));
            members.put("octets", tree::octets(content));
        }
    }
    members.finish()
}

fn read_container(
    value: &Value,
    reading: &mut Reading,
) -> Result<OwnedPduSessionContainer, Refused> {
    let pdu_type = match value
        .as_object()
        .and_then(|object| tree::member(object, "PDU Type"))
    {
        Some((_, written)) => reading.within("PDU Type", written, |value, reading| {
            reading.unsigned(value, 0, 15)
        })? as u8,
        None => {
            let read = reading.members(value, OTHER_CONTAINER)?;
            reading.member(&read, "PDU Type", |value, reading| {
                reading.unsigned(value, 0, 15)
            })? as u8
        }
    };
    match pdu_type {
        0 => {
            let read = reading.members(value, DOWNLINK)?;
            let mut information = DownlinkPduSessionInformation::new(number(
                &read,
                reading,
                "QoS Flow Identifier",
                63,
            )? as u8);
            information.rqi = flag(&read, reading, "RQI")?;
            information.ppi = optional_number(&read, reading, "PPI", 7)?.map(|ppi| ppi as u8);
            information.dl_sending_time_stamp =
                optional_number(&read, reading, "DL Sending Time Stamp", u64::MAX)?;
            information.dl_qfi_sequence_number =
                optional_number(&read, reading, "DL QFI Sequence Number", 0xff_ffff)?
                    .map(|n| n as u32);
            information.dl_mbs_qfi_sequence_number = optional_number(
                &read,
                reading,
                "DL MBS QFI Sequence Number",
                u32::MAX.into(),
            )?
            .map(|n| n as u32);
            information.burst_size =
                optional_number(&read, reading, "BSSize", 0xff_ffff)?.map(|n| n as u32);
            information.time_to_next_burst =
                optional_number(&read, reading, "TTNB", 0xffff)?.map(|n| n as u16);
            Ok(PduSessionContainer::Downlink(information))
        }
        1 => {
            let read = reading.members(value, UPLINK)?;
            let mut information =
                UplinkPduSessionInformation::new(
                    number(&read, reading, "QoS Flow Identifier", 63)? as u8,
                );
            let stamps = [
                "DL Sending Time Stamp Repeated",
                "DL Received Time Stamp",
                "UL Sending Time Stamp",
            ];
            let mut read_stamps = [None; 3];
            for (stamp, name) in read_stamps.iter_mut().zip(stamps) {
                *stamp = optional_number(&read, reading, name, u64::MAX)?;
            }
            information.time_stamps = match read_stamps {
                [
                    Some(dl_sending_repeated),
                    Some(dl_received),
                    Some(ul_sending),
                ] => Some(UplinkTimeStamps {
                    dl_sending_repeated,
                    dl_received,
                    ul_sending,
                }),
                [None, None, None] => None,
                _ => {
                    let why = format!("the three time stamps come together: {}", stamps.join(", "));
                    return Err(reading.refuse(ErrorKind::Value, why));
                }
            };
            let word = |reading: &mut Reading, name| {
                Ok::<_, Refused>(
                    optional_number(&read, reading, name, u32::MAX.into())?.map(|n| n as u32),
                )
            };
            information.dl_delay_result = word(reading, "DL Delay Result")?;
            information.ul_delay_result = word(reading, "UL Delay Result")?;
            information.ul_qfi_sequence_number =
                optional_number(&read, reading, "UL QFI Sequence Number", 0xff_ffff)?
                    .map(|n| n as u32);
            information.n3_n9_delay_result = word(reading, "N3/N9 Delay Result")?;
            information.d1_ul_pdcp_delay_result_ind =
                reading.optional(&read, "D1 UL PDCP Delay Result Ind", |value, reading| {
                    reading.boolean(value)
                })?;
            let half = |reading: &mut Reading, name| {
                Ok::<_, Refused>(optional_number(&read, reading, name, 0xffff)?.map(|n| n as u16))
            };
            information.ul_congestion_information = half(reading, "UL Congestion Information")?;
            information.dl_congestion_information = half(reading, "DL Congestion Information")?;
            information.ul_available_bitrate = word(reading, "UL Available Bitrate")?;
            information.dl_available_bitrate = word(reading, "DL Available Bitrate")?;
            let flags = reading.optional(&read, "New IE Flags", octets)?;
            let content = reading.optional(&read, "octets", octets)?;
            information.unknown_new_ies = match (flags, content) {
                (Some(flags), content) => Some(UnknownNewIes {
                    flags: flags.into(),
                    content: content.unwrap_or_default().into(),
                }),
                (None, None) => None,
                (None, Some(_)) => {
                    let why = "the octets of new IEs come after their New IE Flags";
                    return Err(reading.refuse(ErrorKind::Value, why));
                }
            };
            Ok(PduSessionContainer::Uplink(information))
        }
        pdu_type => {
            let read = reading.members(value, OTHER_CONTAINER)?;
            let content = reading.member(&read, "octets", octets)?;
            if content.first().map(|first| first >> 4) != Some(pdu_type) {
                let why = format!(
                    "the first octet of the octets has PDU Type {pdu_type} in its first four bits"
                );
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            Ok(PduSessionContainer::Other(content.into()))
        }
    }
}

/// The tree of the information elements that are `payload`.
fn elements_tree(payload: &[u8]) -> Value {
    elements_members(payload).unwrap_or_else(|| {
        let mut members = Members::new();
        members.put("octets", tree::octets(payload));
        members.finish()
    })
}

/// The map of the information elements that are `payload`, where they
/// decode, in the ascending order of their types, each once but the Private
/// Extension. Elements that decode encode to the same octets.
fn elements_members(payload: &[u8]) -> Option<Value> {
    let elements = InformationElement::decode_all(payload).ok()?;
    let in_order = elements.windows(2).all(|pair| {
        let (first, second) = (pair[0].kind(), pair[1].kind());
        first < second || first == second && first == InformationElementType::PRIVATE_EXTENSION
    });
    if !in_order {
        return None;
    }
    let mut members = Members::new();
    let mut extensions = Vec::new();
    for element in &elements {
        let name = element.kind().name();
        match element {
            InformationElement::Cause(cause) => members.put("Cause", cause_tree(*cause)),
            InformationElement::Recovery(counter) => {
                members.put(name?, tree::unsigned((*counter).into()))
            }
            InformationElement::TeidDataI(teid) => {
                members.put(name?, tree::unsigned((*teid).into()))
            }
            InformationElement::GtpUPeerAddress(address) => {
                members.put(name?, tree::text(address.to_string()))
            }
            InformationElement::ExtensionHeaderTypeList(types) => {
                let types = types.iter().map(|kind| match TYPES.contains(kind) {
                    true => tree::text(kind.name().expect("a type of the list has a name")),
                    false => tree::unsigned(kind.0.into()),
                });
                members.put(name?, Value::Array(types.collect()))
            }
            InformationElement::PrivateExtension { identifier, value } => {
                let mut extension = Members::new();
                extension.put("Extension Identifier", tree::unsigned((*identifier).into()));
                extension.put("Extension Value", tree::octets(value));
                extensions.push(extension.finish());
            }
            InformationElement::Other { kind, value } => {
                let mut octets = Members::new();
                octets.put("octets", tree::octets(value));
                members.put(
                    name.unwrap_or(NUMBERS[usize::from(kind.0)]),
                    octets.finish(),
                );
            }
        }
    }
    if !extensions.is_empty() {
        members.put("Private Extension", Value::Array(extensions));
    }
    Some(members.finish())
}

/// The octets of the information elements that `value` writes, in the
/// order of their types.
fn read_elements(value: &Value, reading: &mut Reading) -> Result<Vec<u8>, Refused> {
    let Some(object) = value.as_object() else {
        return Err(reading.mismatch("an object", value));
    };
    if let Some((_, written)) = tree::member(object, "octets") {
        if object.len() > 1 {
            let why = "octets writes the information elements whole, and goes alone";
            return Err(reading.refuse(ErrorKind::Value, why));
        }
        return reading.within("octets", written, octets);
    }
    let names: Vec<&str> = ELEMENTS.iter().filter_map(|kind| kind.name()).collect();
    let mut elements: Vec<InformationElement> = Vec::new();
    let mut seen = Vec::new();
    for (written, held) in object.iter() {
        if held.is_null() {
            continue;
        }
        let kind = match tree::named(&names, written) {
            Some(position) => ELEMENTS[position],
            None => match written.parse::<u8>() {
                Ok(number) => {
                    let kind = InformationElementType(number);
                    if let Some(name) = kind.name() {
                        let why = format!("type {number} is the {name}, which goes by its name");
                        return Err(reading.refuse(ErrorKind::Value, why));
                    }
                    kind
                }
                Err(_) => {
                    let why = format!(
                        "{written:?} is not an information element of the tree: it has {}, \
                         and the number of a type that has no name",
                        names.join(", ")
                    );
                    return Err(reading.refuse(ErrorKind::NoSuchMember, why));
                }
            },
        };
        if seen.contains(&kind) {
            let why = format!("the {} is written twice", element_name(kind));
            return Err(reading.refuse(ErrorKind::Value, why));
        }
        seen.push(kind);
        reading.within(element_name(kind), held, |value, reading| {
            read_element(kind, value, reading, &mut elements)
        })?;
    }
    elements.sort_by_key(InformationElement::kind);
    InformationElement::encode_all(&elements)
        .map_err(|error| reading.refuse(ErrorKind::Value, error.to_string()))
}

/// The member of `ies` of an element of type `kind`.
fn element_name(kind: InformationElementType) -> &'static str {
    kind.name().unwrap_or(NUMBERS[usize::from(kind.0)])
}

/// Add to `elements` the element of type `kind` that `value` writes.
fn read_element(
    kind: InformationElementType,
    value: &Value,
    reading: &mut Reading,
    elements: &mut Vec<InformationElement>,
) -> Result<(), Refused> {
    let element = match kind {
        InformationElementType::CAUSE => InformationElement::Cause(read_cause(value, reading)?),
        InformationElementType::RECOVERY => {
            InformationElement::Recovery(reading.unsigned(value, 0, 255)? as u8)
        }
        InformationElementType::TEID_DATA_I => {
            InformationElement::TeidDataI(reading.unsigned(value, 0, u32::MAX.into())? as u32)
        }
        InformationElementType::GTP_U_PEER_ADDRESS => {
            let text = reading.text(value)?;
            match text.parse::<IpAddr>() {
                Ok(address) => InformationElement::GtpUPeerAddress(address),
                Err(_) => return Err(reading.mismatch("an IPv4 or IPv6 address", value)),
            }
        }
        InformationElementType::EXTENSION_HEADER_TYPE_LIST => {
            InformationElement::ExtensionHeaderTypeList(reading.list(value, read_type)?)
        }
        InformationElementType::PRIVATE_EXTENSION => {
            let extensions = reading.list(value, |value, reading| {
                let read = reading.members(value, PRIVATE_EXTENSION)?;
                Ok(InformationElement::PrivateExtension {
                    identifier: number(&read, reading, "Extension Identifier", 0xffff)? as u16,
                    value: (reading.optional(&read, "Extension Value", octets)?)
                        .unwrap_or_default(),
                })
            })?;
            elements.extend(extensions);
            return Ok(());
        }
        kind => {
            let read = reading.members(value, OCTETS)?;
            InformationElement::Other {
                kind,
                value: (reading.optional(&read, "octets", octets)?).unwrap_or_default(),
            }
        }
    };
    elements.push(element);
    Ok(())
}

/// An extension header type of a list: by its name, or by its number where
/// it has none or shares it with a newer type.
fn read_type(value: &Value, reading: &mut Reading) -> Result<ExtensionHeaderType, Refused> {
    if value.is_number() {
        let kind = ExtensionHeaderType(reading.unsigned(value, 0, 255)? as u8);
        if TYPES.contains(&kind) {
            let name = kind.name().expect("a type of the list has a name");
            let why = format!("type {} is the {name}, which goes by its name", kind.0);
            return Err(reading.refuse(ErrorKind::Value, why));
        }
        return Ok(kind);
    }
    let names: Vec<&str> = TYPES.iter().filter_map(|kind| kind.name()).collect();
    Ok(TYPES[reading.named(value, &names)?])
}

fn cause_tree(cause: Cause) -> Value {
    match cause.name() {
        Some(name) => tree::text(name),
        None => tree::unsigned(cause.0.into()),
    }
}

fn read_cause(value: &Value, reading: &mut Reading) -> Result<Cause, Refused> {
    if value.is_number() {
        let cause = Cause(reading.unsigned(value, 0, 255)? as u8);
        if let Some(name) = cause.name() {
            let why = format!("cause {} is {name:?}, which goes by its name", cause.0);
            return Err(reading.refuse(ErrorKind::Value, why));
        }
        return Ok(cause);
    }
    let names: Vec<&str> = CAUSES.iter().filter_map(|cause| cause.name()).collect();
    Ok(CAUSES[reading.named(value, &names)?])
}

/// The kind of message that `message` names.
fn read_kind(value: &Value, reading: &mut Reading) -> Result<MessageType, Refused> {
    if value.is_number() {
        let kind = MessageType(reading.unsigned(value, 0, 255)? as u8);
        if let Some(name) = kind.name() {
            let why = format!(
                "message type {} is the {name}, which goes by its name",
                kind.0
            );
            return Err(reading.refuse(ErrorKind::Value, why));
        }
        return Ok(kind);
    }
    let names: Vec<&str> = MESSAGES.iter().filter_map(|kind| kind.name()).collect();
    Ok(MESSAGES[reading.named(value, &names)?])
}

fn octets(value: &Value, reading: &mut Reading) -> Result<Vec<u8>, Refused> {
    reading.octets(value)
}

fn flag(read: &Read<'_>, reading: &mut Reading, name: &'static str) -> Result<bool, Refused> {
    Ok((reading.optional(read, name, |value, reading| reading.boolean(value))?).unwrap_or(false))
}

fn number(
    read: &Read<'_>,
    reading: &mut Reading,
    name: &'static str,
    most: u64,
) -> Result<u64, Refused> {
    reading.member(read, name, |value, reading| {
        reading.unsigned(value, 0, most)
    })
}

fn optional_number(
    read: &Read<'_>,
    reading: &mut Reading,
    name: &'static str,
    most: u64,
) -> Result<Option<u64>, Refused> {
    reading.optional(read, name, |value, reading| {
        reading.unsigned(value, 0, most)
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn read(value: &Value) -> Result<OwnedPacket, String> {
        tree::from_value(value).map_err(|error| error.to_string())
    }

    /// The tree of a message, which makes the message again.
    fn both_ways(packet: &Packet<'_>, written: &Value) {
        assert_eq!(&packet.to_tree(), written);
        assert_eq!(read(written).as_ref(), Ok(packet));
    }

    /// A G-PDU has its header and its T-PDU; an extension header goes by the
    /// name of its type, and a PDU Session Container has the members of
    /// TS 38.415.
    #[test]
    fn a_g_pdu_has_its_header_and_its_t_pdu() {
        crate::bounded(|| {
            let mut uplink = Packet::uplink(0x1001, 9, vec![0x45, 0, 0, 0x14]);
            uplink.sequence = Some(7);
            both_ways(
                &uplink,
                &oxirush_utils::tree!({
                    "message": "G-PDU",
                    "header": {
                        "TEID": 4097,
                        "Sequence Number": 7,
                        "Extension Headers": [
                            {"PDU Session Container": {"PDU Type": 1, "QoS Flow Identifier": 9}}
                        ]
                    },
                    "t-pdu": "45000014"
                }),
            );
            let mut information = DownlinkPduSessionInformation::new(5);
            information.rqi = true;
            information.ppi = Some(3);
            information.burst_size = Some(1000);
            let mut downlink = Packet::g_pdu(0x2002, Vec::new())
                .with_pdu_session_container(PduSessionContainer::Downlink(information));
            downlink.n_pdu_number = Some(4);
            downlink.extension_headers.extend([
                ExtensionHeader::LongPdcpPduNumber {
                    number: 70000,
                    legacy_type: true,
                },
                ExtensionHeader::UdpPort(2152),
                ExtensionHeader::Other {
                    kind: ExtensionHeaderType(0x21),
                    content: vec![1, 2].into(),
                },
            ]);
            both_ways(
                &downlink,
                &oxirush_utils::tree!({
                    "message": "G-PDU",
                    "header": {
                        "TEID": 8194,
                        "N-PDU Number": 4,
                        "Extension Headers": [
                            {"PDU Session Container": {
                                "PDU Type": 0,
                                "RQI": true,
                                "QoS Flow Identifier": 5,
                                "PPI": 3,
                                "BSSize": 1000
                            }},
                            {"Long PDCP PDU Number": 70000, "legacy_type": true},
                            {"UDP Port": 2152},
                            {"type": 33, "octets": "0102"}
                        ]
                    },
                    "t-pdu": ""
                }),
            );
            // A name is read however it is written.
            let written = oxirush_utils::tree!({
                "message": "g_pdu",
                "header": {"teid": 1, "extension headers": [{"udp-port": 2152}]}
            });
            let mut plain = Packet::g_pdu(1, Vec::new());
            plain.extension_headers.push(ExtensionHeader::UdpPort(2152));
            assert_eq!(read(&written), Ok(plain));
        });
    }

    /// The information elements of a signalling message are a map, by the
    /// names of table 8.1-1: a list for the Private Extension, octets for an
    /// element that the crate keeps as received, under its name or its
    /// number.
    #[test]
    fn the_elements_of_a_signalling_message_are_a_map() {
        crate::bounded(|| {
            let indication = Packet::error_indication(0x1001, Ipv4Addr::new(10, 0, 0, 1).into());
            both_ways(
                &indication,
                &oxirush_utils::tree!({
                    "message": "Error Indication",
                    "header": {"TEID": 0, "Sequence Number": 0},
                    "ies": {
                        "Tunnel Endpoint Identifier Data I": 4097,
                        "GTP-U Peer Address": "10.0.0.1"
                    }
                }),
            );
            let mut response = Packet::echo_response(3);
            response
                .set_information_elements(&[
                    InformationElement::Cause(Cause::INVALID_MESSAGE_FORMAT),
                    InformationElement::Recovery(0),
                    InformationElement::Other {
                        kind: InformationElementType(17),
                        value: vec![0, 0, 0, 9],
                    },
                    InformationElement::Other {
                        kind: InformationElementType::RECOVERY_TIME_STAMP,
                        value: vec![0xea, 0, 0, 1],
                    },
                    InformationElement::PrivateExtension {
                        identifier: 10415,
                        value: vec![1],
                    },
                    InformationElement::PrivateExtension {
                        identifier: 7,
                        value: Vec::new(),
                    },
                ])
                .unwrap();
            both_ways(
                &response,
                &oxirush_utils::tree!({
                    "message": "Echo Response",
                    "header": {"TEID": 0, "Sequence Number": 3},
                    "ies": {
                        "Cause": "Invalid message format",
                        "Recovery": 0,
                        "17": {"octets": "00000009"},
                        "Recovery Time Stamp": {"octets": "ea000001"},
                        "Private Extension": [
                            {"Extension Identifier": 10415, "Extension Value": "01"},
                            {"Extension Identifier": 7, "Extension Value": ""}
                        ]
                    }
                }),
            );
            // The older value of a type goes by its number in a list.
            let notification = Packet::supported_extension_headers_notification(&[
                ExtensionHeaderType::PDU_SESSION_CONTAINER,
                ExtensionHeaderType::LONG_PDCP_PDU_NUMBER_LEGACY,
                ExtensionHeaderType(0x21),
            ]);
            both_ways(
                &notification,
                &oxirush_utils::tree!({
                    "message": "Supported Extension Headers Notification",
                    "header": {"TEID": 0, "Sequence Number": 0},
                    "ies": {"Extension Header Type List": ["PDU Session Container", 130, 33]}
                }),
            );
            // An End Marker, which has none, and a kind of no name.
            both_ways(
                &Packet::end_marker(5),
                &oxirush_utils::tree!({"message": "End Marker", "header": {"TEID": 5}, "ies": {}}),
            );
            both_ways(
                &Packet::new(MessageType(16), 0, Vec::new()),
                &oxirush_utils::tree!({"message": 16, "header": {"TEID": 0}, "ies": {}}),
            );
            // Elements are written in the order of their types, whatever
            // the order of the tree.
            let written = oxirush_utils::tree!({
                "message": "Error Indication",
                "header": {"TEID": 0, "Sequence Number": 0},
                "ies": {"GTP-U Peer Address": "10.0.0.1", "TEID Data I": 4097}
            });
            assert!(
                read(&written).is_err(),
                "the name of type 16 is that of table 8.1-1"
            );
            let written = oxirush_utils::tree!({
                "message": "Error Indication",
                "header": {"TEID": 0, "Sequence Number": 0},
                "ies": {"GTP-U Peer Address": "10.0.0.1", "Tunnel Endpoint Identifier Data I": 4097}
            });
            assert_eq!(read(&written), Ok(indication));
        });
    }

    /// Elements that do not decode, out of the order of their types or
    /// repeated are their octets, whole, and come back as they were.
    #[test]
    fn elements_out_of_order_are_their_octets() {
        crate::bounded(|| {
            for payload in [
                // Recovery after TEID Data I.
                vec![16, 0, 0, 0, 1, 14, 0],
                // Recovery twice.
                vec![14, 0, 14, 0],
                // A TV type of no known length.
                vec![100, 1],
                // A GTP-U Peer Address of three octets.
                vec![133, 0, 3, 10, 0, 0],
            ] {
                let mut packet = Packet::echo_response(1);
                packet.payload = payload.clone().into();
                let written = packet.to_tree();
                assert_eq!(
                    written["ies"],
                    oxirush_utils::tree!({"octets": tree::hex(&payload)})
                );
                assert_eq!(read(&written), Ok(packet));
            }
        });
    }

    /// What is not a message is refused, with where and why.
    #[test]
    fn what_is_not_a_message_is_refused() {
        crate::bounded(|| {
            let refused = |written: Value, expected: &str| {
                let error = read(&written).unwrap_err();
                assert!(error.contains(expected), "{error}");
            };
            refused(
                oxirush_utils::tree!({"message": "G-PDU", "header": {"TEID": 1}, "ies": {}}),
                "a G-PDU has no information elements",
            );
            refused(
                oxirush_utils::tree!({"message": "Echo Request", "header": {"TEID": 0}, "t-pdu": "45"}),
                "only a G-PDU has a t-pdu",
            );
            refused(
                oxirush_utils::tree!({"message": 255, "header": {"TEID": 0}}),
                "message type 255 is the G-PDU, which goes by its name",
            );
            refused(
                oxirush_utils::tree!({"message": "Echo", "header": {"TEID": 0}}),
                "\"Echo\" is none of its names",
            );
            refused(
                oxirush_utils::tree!({"message": "G-PDU", "header": {"TEID": 0, "QFI": 9}}),
                "\"QFI\" is not a member",
            );
            refused(
                oxirush_utils::tree!({"message": "G-PDU", "header": {"Sequence Number": 1}}),
                "the member is missing, at header/TEID",
            );
            refused(
                oxirush_utils::tree!({"message": "Echo Request", "header": {"TEID": 0}, "ies": {"Recovry": 0}}),
                "\"Recovry\" is not an information element of the tree: it has Cause, Recovery",
            );
            refused(
                oxirush_utils::tree!({"message": "Echo Request", "header": {"TEID": 0}, "ies": {"14": {"octets": "00"}}}),
                "type 14 is the Recovery, which goes by its name",
            );
            refused(
                oxirush_utils::tree!({"message": "Echo Request", "header": {"TEID": 0}, "ies": {"Recovery": 0, "recovery": 1}}),
                "the Recovery is written twice",
            );
            refused(
                oxirush_utils::tree!({"message": "Echo Response", "header": {"TEID": 0}, "ies": {"Cause": 193}}),
                "cause 193 is \"Invalid message format\", which goes by its name",
            );
            refused(
                oxirush_utils::tree!({"message": "Echo Response", "header": {"TEID": 0}, "ies": {"Recovery": 0, "octets": "0e00"}}),
                "octets writes the information elements whole, and goes alone",
            );
            refused(
                oxirush_utils::tree!({"message": "Error Indication", "header": {"TEID": 0}, "ies": {"GTP-U Peer Address": "here"}}),
                "an IPv4 or IPv6 address is expected",
            );
            let header = |extension: Value| oxirush_utils::tree!({"message": "G-PDU", "header": {"TEID": 1, "Extension Headers": [extension]}});
            refused(
                header(oxirush_utils::tree!({"UDP Port": 2152, "legacy_type": true})),
                "the UDP Port has one type",
            );
            refused(
                header(oxirush_utils::tree!({"UDP Port": 2152, "PDCP PDU Number": 1})),
                "an extension header is one of UDP Port",
            );
            refused(
                header(oxirush_utils::tree!({"type": 133, "octets": "0000"})),
                "type 0x85 is the PDU Session Container, which goes by its name",
            );
            refused(
                header(
                    oxirush_utils::tree!({"PDU Session Container": {"PDU Type": 1, "QoS Flow Identifier": 64}}),
                ),
                "a number from 0 to 63 is expected, and 64 is written, at header/Extension Headers/0/PDU Session Container/QoS Flow Identifier",
            );
            refused(
                header(
                    oxirush_utils::tree!({"PDU Session Container": {"PDU Type": 1, "QoS Flow Identifier": 1, "UL Sending Time Stamp": 5}}),
                ),
                "the three time stamps come together",
            );
            refused(
                header(
                    oxirush_utils::tree!({"PDU Session Container": {"PDU Type": 2, "octets": "1000"}}),
                ),
                "the first octet of the octets has PDU Type 2",
            );
            // A tree that the encoder refuses: a RAN Container of three octets.
            refused(
                header(oxirush_utils::tree!({"RAN Container": "000000"})),
                "RAN Container",
            );
        });
    }
}
