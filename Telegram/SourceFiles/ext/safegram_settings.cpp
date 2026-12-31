/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_settings.h"

#include "settings.h"

#include <QtCore/QDateTime>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QSaveFile>

#include <algorithm>

namespace SafeGram {
namespace {

constexpr auto kMinAccounts = 3;
constexpr auto kMaxAccounts = 10;
constexpr auto kMinDeletedOpacity = 25;
constexpr auto kMaxDeletedOpacity = 100;
constexpr auto kMaxDeletedLabelLength = 32;

[[nodiscard]] QString NormalizeDeletedLabel(const QString &label) {
	return label.trimmed().left(kMaxDeletedLabelLength);
}

[[nodiscard]] int64 CurrentEpochSecs() {
	return QDateTime::currentSecsSinceEpoch();
}

[[nodiscard]] bool LocalMuteActive(int64 until, int64 now) {
	return !until || (until > now);
}

[[nodiscard]] int NormalizeRetentionDays(int days) {
	if (days <= 0) {
		return 0;
	}
	if (days <= 7) {
		return 7;
	}
	if (days <= 30) {
		return 30;
	}
	return 90;
}

} // namespace

Settings &Settings::Instance() {
	static Settings instance;
	return instance;
}

QString Settings::filePath() const {
	const auto base = cWorkingDir();
	if (base.isEmpty()) {
		return QString();
	}
	return base + u"tdata/safegram/settings.json"_q;
}

void Settings::ensureLoaded() const {
	if (_loaded.load(std::memory_order_acquire)) {
		return;
	}
	const_cast<Settings*>(this)->load();
}

void Settings::load() {
	std::lock_guard<std::mutex> lock(_mutex);
	const auto path = filePath();
	if (path.isEmpty()) {
		return;
	}
	_loaded.store(true, std::memory_order_release);

	QFile file(path);
	if (!file.exists() || !file.open(QIODevice::ReadOnly)) {
		return;
	}
	auto parseError = QJsonParseError();
	const auto doc = QJsonDocument::fromJson(file.readAll(), &parseError);
	if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
		return;
	}
	const auto obj = doc.object();
	_adBlock.store(obj.value(u"adBlock"_q).toBool(true));
	_antiDelete.store(obj.value(u"antiDelete"_q).toBool(true));
	_antiDeleteOwn.store(obj.value(u"antiDeleteOwn"_q).toBool(false));
	_editHistory.store(obj.value(u"editHistory"_q).toBool(true));
	_archiveRetentionDays.store(NormalizeRetentionDays(
		obj.value(u"archiveRetentionDays"_q).toInt(30)));
	_streamerMode.store(obj.value(u"streamerMode"_q).toBool(false));
	_hidePhoneNumber.store(obj.value(u"hidePhoneNumber"_q).toBool(true));
	_hideStories.store(obj.value(u"hideStories"_q).toBool(false));
	_disableAutoNextChannel.store(
		obj.value(u"disableAutoNextChannel"_q).toBool(true));
	_confirmBeforeCall.store(obj.value(u"confirmBeforeCall"_q).toBool(true));
	_showSecondsInTime.store(obj.value(u"showSecondsInTime"_q).toBool(false));
	_showPeerMetadata.store(obj.value(u"showPeerMetadata"_q).toBool(true));
	_compactBubbles.store(obj.value(u"compactBubbles"_q).toBool(false));
	_hideClutter.store(obj.value(u"hideClutter"_q).toBool(false));
	_recentActionsButton.store(
		obj.value(u"recentActionsButton"_q).toBool(true));
	_maxAccounts.store(std::clamp(
		obj.value(u"maxAccounts"_q).toInt(10),
		kMinAccounts,
		kMaxAccounts));
	_deletedOpacity.store(std::clamp(
		obj.value(u"deletedOpacity"_q).toInt(100),
		kMinDeletedOpacity,
		kMaxDeletedOpacity));
	const auto label = obj.value(u"deletedLabel"_q);
	if (label.isString()) {
		_deletedLabel = NormalizeDeletedLabel(label.toString());
	}
	_localMuteEnabled.store(obj.value(u"localMuteEnabled"_q).toBool(false));
	_muteBots.store(obj.value(u"muteBots"_q).toBool(false));

	_localMutes.clear();
	const auto now = CurrentEpochSecs();
	for (const auto &value : obj.value(u"localMutes"_q).toArray()) {
		const auto entry = value.toObject();
		auto accountOk = false;
		auto peerOk = false;
		const auto accountId = entry.value(u"account"_q).toString()
			.toULongLong(&accountOk);
		const auto peerId = entry.value(u"peer"_q).toString()
			.toULongLong(&peerOk);
		const auto topicRootId = int64(entry.value(u"topic"_q).toInteger(0));
		const auto until = int64(entry.value(u"until"_q).toInteger(-1));
		if (accountOk
			&& peerOk
			&& peerId
			&& topicRootId >= 0
			&& until >= 0
			&& LocalMuteActive(until, now)) {
			_localMutes[LocalMuteKey{ accountId, peerId, topicRootId }] = until;
		}
	}
}

void Settings::save() {
	QJsonObject obj;
	QString path;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		path = filePath();
		if (path.isEmpty()) {
			return;
		}
		obj.insert(u"adBlock"_q, _adBlock.load());
		obj.insert(u"antiDelete"_q, _antiDelete.load());
		obj.insert(u"antiDeleteOwn"_q, _antiDeleteOwn.load());
		obj.insert(u"editHistory"_q, _editHistory.load());
		obj.insert(u"archiveRetentionDays"_q, _archiveRetentionDays.load());
		obj.insert(u"streamerMode"_q, _streamerMode.load());
		obj.insert(u"hidePhoneNumber"_q, _hidePhoneNumber.load());
		obj.insert(u"hideStories"_q, _hideStories.load());
		obj.insert(u"disableAutoNextChannel"_q, _disableAutoNextChannel.load());
		obj.insert(u"confirmBeforeCall"_q, _confirmBeforeCall.load());
		obj.insert(u"showSecondsInTime"_q, _showSecondsInTime.load());
		obj.insert(u"showPeerMetadata"_q, _showPeerMetadata.load());
		obj.insert(u"compactBubbles"_q, _compactBubbles.load());
		obj.insert(u"hideClutter"_q, _hideClutter.load());
		obj.insert(u"recentActionsButton"_q, _recentActionsButton.load());
		obj.insert(u"maxAccounts"_q, _maxAccounts.load());
		obj.insert(u"deletedOpacity"_q, _deletedOpacity.load());
		obj.insert(u"deletedLabel"_q, _deletedLabel);
		obj.insert(u"localMuteEnabled"_q, _localMuteEnabled.load());
		obj.insert(u"muteBots"_q, _muteBots.load());

		const auto now = CurrentEpochSecs();
		auto mutes = QJsonArray();
		for (const auto &[key, until] : _localMutes) {
			if (!LocalMuteActive(until, now)) {
				continue;
			}
			auto entry = QJsonObject();
			entry.insert(u"account"_q, QString::number(key.accountId));
			entry.insert(u"peer"_q, QString::number(key.peerId));
			if (key.topicRootId != 0) {
				entry.insert(u"topic"_q, qint64(key.topicRootId));
			}
			entry.insert(u"until"_q, qint64(until));
			mutes.append(entry);
		}
		obj.insert(u"localMutes"_q, mutes);
	}

	const auto dir = QFileInfo(path).absolutePath();
	QDir().mkpath(dir);

	QSaveFile file(path);
	if (!file.open(QIODevice::WriteOnly)) {
		return;
	}
	file.write(QJsonDocument(obj).toJson(QJsonDocument::Indented));
	file.commit();
	QFile::setPermissions(
		path,
		QFileDevice::ReadOwner | QFileDevice::WriteOwner);
}

void Settings::notifyChanged() {
	save();
	crl::on_main([this] {
		_changes.fire({});
	});
}

bool Settings::adBlock() const {
	ensureLoaded();
	return _adBlock.load();
}

void Settings::setAdBlock(bool value) {
	ensureLoaded();
	if (_adBlock.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::antiDelete() const {
	ensureLoaded();
	return _antiDelete.load();
}

void Settings::setAntiDelete(bool value) {
	ensureLoaded();
	if (_antiDelete.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::antiDeleteOwn() const {
	ensureLoaded();
	return _antiDeleteOwn.load();
}

void Settings::setAntiDeleteOwn(bool value) {
	ensureLoaded();
	if (_antiDeleteOwn.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::editHistory() const {
	ensureLoaded();
	return _editHistory.load();
}

void Settings::setEditHistory(bool value) {
	ensureLoaded();
	if (_editHistory.exchange(value) != value) {
		notifyChanged();
	}
}

int Settings::archiveRetentionDays() const {
	ensureLoaded();
	return _archiveRetentionDays.load();
}

void Settings::setArchiveRetentionDays(int days) {
	ensureLoaded();
	const auto normalized = NormalizeRetentionDays(days);
	if (_archiveRetentionDays.exchange(normalized) != normalized) {
		notifyChanged();
	}
}

bool Settings::streamerMode() const {
	ensureLoaded();
	return _streamerMode.load();
}

void Settings::setStreamerMode(bool value) {
	ensureLoaded();
	if (_streamerMode.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::hidePhoneNumber() const {
	ensureLoaded();
	return _hidePhoneNumber.load();
}

void Settings::setHidePhoneNumber(bool value) {
	ensureLoaded();
	if (_hidePhoneNumber.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::hideStories() const {
	ensureLoaded();
	return _hideStories.load();
}

void Settings::setHideStories(bool value) {
	ensureLoaded();
	if (_hideStories.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::disableAutoNextChannel() const {
	ensureLoaded();
	return _disableAutoNextChannel.load();
}

void Settings::setDisableAutoNextChannel(bool value) {
	ensureLoaded();
	if (_disableAutoNextChannel.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::confirmBeforeCall() const {
	ensureLoaded();
	return _confirmBeforeCall.load();
}

void Settings::setConfirmBeforeCall(bool value) {
	ensureLoaded();
	if (_confirmBeforeCall.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::showSecondsInTime() const {
	ensureLoaded();
	return _showSecondsInTime.load();
}

void Settings::setShowSecondsInTime(bool value) {
	ensureLoaded();
	if (_showSecondsInTime.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::showPeerMetadata() const {
	ensureLoaded();
	return _showPeerMetadata.load();
}

void Settings::setShowPeerMetadata(bool value) {
	ensureLoaded();
	if (_showPeerMetadata.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::compactBubbles() const {
	ensureLoaded();
	return _compactBubbles.load();
}

void Settings::setCompactBubbles(bool value) {
	ensureLoaded();
	if (_compactBubbles.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::hideClutter() const {
	ensureLoaded();
	return _hideClutter.load();
}

void Settings::setHideClutter(bool value) {
	ensureLoaded();
	if (_hideClutter.exchange(value) != value) {
		notifyChanged();
	}
}

bool Settings::recentActionsButton() const {
	ensureLoaded();
	return _recentActionsButton.load();
}

void Settings::setRecentActionsButton(bool value) {
	ensureLoaded();
	if (_recentActionsButton.exchange(value) != value) {
		notifyChanged();
	}
}

int Settings::maxAccounts() const {
	ensureLoaded();
	return _maxAccounts.load();
}

void Settings::setMaxAccounts(int count) {
	ensureLoaded();
	const auto clamped = std::clamp(count, kMinAccounts, kMaxAccounts);
	if (_maxAccounts.exchange(clamped) != clamped) {
		notifyChanged();
	}
}

int Settings::deletedOpacity() const {
	ensureLoaded();
	return _deletedOpacity.load();
}

void Settings::setDeletedOpacity(int percent) {
	ensureLoaded();
	const auto clamped = std::clamp(
		percent,
		kMinDeletedOpacity,
		kMaxDeletedOpacity);
	if (_deletedOpacity.exchange(clamped) != clamped) {
		notifyChanged();
	}
}

QString Settings::deletedLabel() const {
	ensureLoaded();
	std::lock_guard<std::mutex> lock(_mutex);
	return _deletedLabel;
}

void Settings::setDeletedLabel(const QString &label) {
	ensureLoaded();
	const auto normalized = NormalizeDeletedLabel(label);
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_deletedLabel == normalized) {
			return;
		}
		_deletedLabel = normalized;
	}
	notifyChanged();
}

bool Settings::localMuteEnabled() const {
	ensureLoaded();
	return _localMuteEnabled.load();
}

void Settings::setLocalMuteEnabled(bool value) {
	ensureLoaded();
	if (_localMuteEnabled.exchange(value) != value) {
		notifyChanged();
	}
}

std::optional<int64> Settings::localMuteUntil(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId) const {
	ensureLoaded();
	const auto now = CurrentEpochSecs();
	std::lock_guard<std::mutex> lock(_mutex);
	const auto i = _localMutes.find(
		LocalMuteKey{ accountId, peerId, topicRootId });
	if (i == _localMutes.end() || !LocalMuteActive(i->second, now)) {
		return std::nullopt;
	}
	return i->second;
}

bool Settings::isLocallyMuted(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId) const {
	if (!localMuteEnabled()) {
		return false;
	}
	if (localMuteUntil(accountId, peerId, topicRootId).has_value()) {
		return true;
	}
	return (topicRootId != 0)
		&& localMuteUntil(accountId, peerId, 0).has_value();
}

void Settings::setLocalMute(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId,
		int64 until) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_localMutes[LocalMuteKey{ accountId, peerId, topicRootId }]
			= std::max(until, int64(0));
	}
	notifyChanged();
}

void Settings::clearLocalMute(
		uint64 accountId,
		uint64 peerId,
		int64 topicRootId) {
	ensureLoaded();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (!_localMutes.erase(
				LocalMuteKey{ accountId, peerId, topicRootId })) {
			return;
		}
	}
	notifyChanged();
}

std::vector<LocalMuteEntry> Settings::activeLocalMutes(
		uint64 accountId) const {
	ensureLoaded();
	const auto now = CurrentEpochSecs();
	std::vector<LocalMuteEntry> result;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		for (const auto &[key, until] : _localMutes) {
			if (key.accountId == accountId && LocalMuteActive(until, now)) {
				result.push_back({
					.accountId = key.accountId,
					.peerId = key.peerId,
					.topicRootId = key.topicRootId,
					.until = until,
				});
			}
		}
	}
	return result;
}

void Settings::clearAllLocalMutes(uint64 accountId) {
	ensureLoaded();
	auto removed = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		for (auto i = _localMutes.begin(); i != _localMutes.end();) {
			if (i->first.accountId == accountId) {
				i = _localMutes.erase(i);
				removed = true;
			} else {
				++i;
			}
		}
	}
	if (removed) {
		notifyChanged();
	}
}

bool Settings::muteBots() const {
	ensureLoaded();
	return _muteBots.load();
}

void Settings::setMuteBots(bool value) {
	ensureLoaded();
	if (_muteBots.exchange(value) != value) {
		notifyChanged();
	}
}

rpl::producer<> Settings::changes() const {
	return _changes.events();
}

rpl::producer<bool> Settings::adBlockValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return adBlock(); })
		| rpl::distinct_until_changed();
}

rpl::producer<bool> Settings::streamerModeValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return streamerMode(); })
		| rpl::distinct_until_changed();
}

rpl::producer<bool> Settings::hidePhoneNumberValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return hidePhoneNumber(); })
		| rpl::distinct_until_changed();
}

rpl::producer<bool> Settings::hideStoriesValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return hideStories(); })
		| rpl::distinct_until_changed();
}

rpl::producer<bool> Settings::showPeerMetadataValue() const {
	return rpl::single(rpl::empty) | rpl::then(_changes.events())
		| rpl::map([this] { return showPeerMetadata(); })
		| rpl::distinct_until_changed();
}

} // namespace SafeGram
