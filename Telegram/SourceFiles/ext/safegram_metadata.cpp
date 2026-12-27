/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_metadata.h"

#include "data/data_peer.h"
#include "ui/image/image_location.h"

#include <array>

namespace SafeGram {
namespace {

struct IdMilestone {
	uint64 id;
	const char *label;
};

// Offline historical Telegram User ID registration milestones (zero network calls).
constexpr std::array<IdMilestone, 26> kMilestones = {{
	{ 1000000ULL,       "Oct 2013" },
	{ 10000000ULL,      "Nov 2013" },
	{ 50000000ULL,      "Feb 2014" },
	{ 100000000ULL,     "Feb 2015" },
	{ 200000000ULL,     "Feb 2016" },
	{ 300000000ULL,     "Nov 2016" },
	{ 400000000ULL,     "Jul 2017" },
	{ 500000000ULL,     "Dec 2017" },
	{ 600000000ULL,     "May 2018" },
	{ 700000000ULL,     "Oct 2018" },
	{ 800000000ULL,     "Mar 2019" },
	{ 900000000ULL,     "Aug 2019" },
	{ 1000000000ULL,    "Dec 2019" },
	{ 1200000000ULL,    "May 2020" },
	{ 1400000000ULL,    "Oct 2020" },
	{ 1600000000ULL,    "Jan 2021" },
	{ 1800000000ULL,    "May 2021" },
	{ 2000000000ULL,    "Sep 2021" },
	{ 5000000000ULL,    "Nov 2021" },
	{ 5300000000ULL,    "Apr 2022" },
	{ 5600000000ULL,    "Oct 2022" },
	{ 6000000000ULL,    "Feb 2023" },
	{ 6500000000ULL,    "Sep 2023" },
	{ 7000000000ULL,    "Mar 2024" },
	{ 7600000000ULL,    "Oct 2024" },
	{ 8200000000ULL,    "Mid 2025" },
}};

} // namespace

QString FormatPeerId(PeerId peerId) {
	if (peerIsChannel(peerId)) {
		return u"-100"_q + QString::number(peerToChannel(peerId).bare);
	}
	if (peerIsChat(peerId)) {
		return u"-"_q + QString::number(peerToChat(peerId).bare);
	}
	return QString::number(peerToUser(peerId).bare);
}

int PeerDcId(not_null<PeerData*> peer) {
	const auto location = peer->userpicLocation();
	if (const auto storage = std::get_if<StorageFileLocation>(
			&location.file().data)) {
		return storage->dcId();
	}
	return 0;
}

QString EstimateRegistrationDate(uint64 rawUserId) {
	if (rawUserId == 0) {
		return QString();
	}
	if (rawUserId < kMilestones.front().id) {
		return u"< "_q + QString::fromLatin1(kMilestones.front().label);
	}
	for (std::size_t i = 1; i < kMilestones.size(); ++i) {
		if (rawUserId < kMilestones[i].id) {
			return u"~"_q
				+ QString::fromLatin1(kMilestones[i - 1].label)
				+ u" – "_q
				+ QString::fromLatin1(kMilestones[i].label);
		}
	}
	return u"> "_q + QString::fromLatin1(kMilestones.back().label);
}

} // namespace SafeGram
