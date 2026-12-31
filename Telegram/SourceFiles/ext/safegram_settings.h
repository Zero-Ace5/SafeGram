/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

#include <atomic>
#include <mutex>

namespace SafeGram {

class Settings final {
public:
	static Settings &Instance();

	void load();
	void save();

	[[nodiscard]] bool adBlock() const;
	void setAdBlock(bool value);

	[[nodiscard]] bool antiDelete() const;
	void setAntiDelete(bool value);

	[[nodiscard]] bool antiDeleteOwn() const;
	void setAntiDeleteOwn(bool value);

	[[nodiscard]] bool editHistory() const;
	void setEditHistory(bool value);

	[[nodiscard]] int archiveRetentionDays() const;
	void setArchiveRetentionDays(int days);

	[[nodiscard]] bool streamerMode() const;
	void setStreamerMode(bool value);

	[[nodiscard]] bool hidePhoneNumber() const;
	void setHidePhoneNumber(bool value);

	[[nodiscard]] bool hideStories() const;
	void setHideStories(bool value);

	[[nodiscard]] bool disableAutoNextChannel() const;
	void setDisableAutoNextChannel(bool value);

	[[nodiscard]] bool confirmBeforeCall() const;
	void setConfirmBeforeCall(bool value);

	[[nodiscard]] bool showSecondsInTime() const;
	void setShowSecondsInTime(bool value);

	[[nodiscard]] bool showPeerMetadata() const;
	void setShowPeerMetadata(bool value);

	[[nodiscard]] bool compactBubbles() const;
	void setCompactBubbles(bool value);

	[[nodiscard]] bool hideClutter() const;
	void setHideClutter(bool value);

	[[nodiscard]] bool recentActionsButton() const;
	void setRecentActionsButton(bool value);

	[[nodiscard]] int maxAccounts() const;
	void setMaxAccounts(int count);

	[[nodiscard]] rpl::producer<> changes() const;
	[[nodiscard]] rpl::producer<bool> adBlockValue() const;
	[[nodiscard]] rpl::producer<bool> streamerModeValue() const;
	[[nodiscard]] rpl::producer<bool> hidePhoneNumberValue() const;
	[[nodiscard]] rpl::producer<bool> hideStoriesValue() const;
	[[nodiscard]] rpl::producer<bool> showPeerMetadataValue() const;

private:
	Settings() = default;

	void ensureLoaded() const;
	void notifyChanged();
	[[nodiscard]] QString filePath() const;

	mutable std::mutex _mutex;
	mutable std::atomic<bool> _loaded = false;

	std::atomic<bool> _adBlock = true;
	std::atomic<bool> _antiDelete = true;
	std::atomic<bool> _antiDeleteOwn = false;
	std::atomic<bool> _editHistory = true;
	std::atomic<int> _archiveRetentionDays = 30;
	std::atomic<bool> _streamerMode = false;
	std::atomic<bool> _hidePhoneNumber = true;
	std::atomic<bool> _hideStories = false;
	std::atomic<bool> _disableAutoNextChannel = true;
	std::atomic<bool> _confirmBeforeCall = true;
	std::atomic<bool> _showSecondsInTime = false;
	std::atomic<bool> _showPeerMetadata = true;
	std::atomic<bool> _compactBubbles = false;
	std::atomic<bool> _hideClutter = false;
	std::atomic<bool> _recentActionsButton = true;
	std::atomic<int> _maxAccounts = 10;

	rpl::event_stream<> _changes;
};

} // namespace SafeGram
