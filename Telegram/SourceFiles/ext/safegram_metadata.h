/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

#include "data/data_peer_id.h"

class PeerData;

namespace SafeGram {

[[nodiscard]] QString FormatPeerId(PeerId peerId);
[[nodiscard]] int PeerDcId(not_null<PeerData*> peer);
[[nodiscard]] QString EstimateRegistrationDate(uint64 rawUserId);

} // namespace SafeGram
