<script lang="ts">
	import { getCurrentUser, setCurrentUser } from '$lib/current_user.svelte';
	import { getAccountStatus, isEmailVerified, fetchAccountStatus } from '$lib/account_status.svelte';
	import { KeycastApi } from '$lib/keycast_api.svelte';
	import AtprotoSettingsCard from '$lib/components/AtprotoSettingsCard.svelte';
	import PasswordInput from '$lib/components/PasswordInput.svelte';
	import { BRAND } from '$lib/brand';
	import { toast } from 'svelte-hot-french-toast';
	import { goto } from '$app/navigation';

	const api = new KeycastApi();
	const currentUser = $derived(getCurrentUser());
	const user = $derived(currentUser);
	const authMethod = $derived(currentUser?.authMethod);
	const accountStatus = $derived(getAccountStatus());
	const emailVerified = $derived(isEmailVerified());

	// Fetch account status when auth method is confirmed as cookie
	let accountStatusFetched = $state(false);
	let tikTokAvailable = $state(false);
	$effect(() => {
		if (authMethod === 'cookie' && !accountStatusFetched) {
			accountStatusFetched = true;
			fetchAccountStatus();
			api.get<{ enabled: boolean }>('/oauth/tiktok/status')
				.then(({ enabled }) => { tikTokAvailable = enabled === true; })
				.catch(() => { tikTokAvailable = false; });
		}
	});

	// Password verification state (shared)
	let mainPassword = $state('');
	let isVerifying = $state(false);
	let isPasswordVerified = $state(false);

	// Export Key Section
	let exportedNsec = $state('');
	let showExportedNsec = $state(false);
	let isExporting = $state(false);

	// Change Password Section
	let newPassword = $state('');
	let confirmNewPassword = $state('');
	let isChangingPassword = $state(false);
	let isStartingPasswordSetup = $state(false);

	// Change Email Section
	let newEmail = $state('');
	let isChangingEmail = $state(false);

	// Change Key Section
	let newNsec = $state('');
	let confirmText = $state('');
	let isChanging = $state(false);
	let showConfirmModal = $state(false);

	// Only allow hosted account sessions to use this page.
	// Use untrack to prevent infinite loops during navigation
	$effect(() => {
		if (authMethod && authMethod !== 'cookie') {
			toast.error('Sign in to your Keycast account to manage security settings');
			goto('/', { replaceState: true });
		}
	});

	async function handleStartPasswordSetup() {
		isStartingPasswordSetup = true;
		try {
			const response = await fetch('/api/user/start-password-setup', { method: 'POST' });
			if (!response.ok) throw new Error('Could not start password setup');
			toast.success('Check your account email for a password setup link. If you recently requested one, use the latest email.');
		} catch {
			toast.error('Could not start password setup. Sign in again and retry.');
		} finally {
			isStartingPasswordSetup = false;
		}
	}

	async function handleVerifyPassword() {
		if (!mainPassword) {
			toast.error('Please enter your password');
			return;
		}

		try {
			isVerifying = true;

			// Verify password
			await api.post('/user/verify-password', { password: mainPassword });

			isPasswordVerified = true;
			toast.success('Password verified - security settings unlocked');
		} catch (err: any) {
			console.error('Verify error:', err);
			toast.error(err.message || 'Invalid password');
		} finally {
			isVerifying = false;
		}
	}

	async function handleExportKey() {
		try {
			isExporting = true;

			// Get the nsec using the verified password
			const response = await api.post<{ key: string }>('/user/export-key', {
				password: mainPassword,
				format: 'nsec'
			});

			exportedNsec = response.key;
			showExportedNsec = false; // Start hidden
			toast.success('Private key exported successfully');
		} catch (err: any) {
			console.error('Export error:', err);
			toast.error(err.message || 'Failed to export key');
		} finally {
			isExporting = false;
		}
	}

	async function handleChangePassword() {
		if (!newPassword || !confirmNewPassword) {
			toast.error('Please fill in both password fields');
			return;
		}
		if (newPassword.length < 8) {
			toast.error('New password must be at least 8 characters');
			return;
		}
		if (newPassword !== confirmNewPassword) {
			toast.error('New passwords do not match');
			return;
		}
		if (newPassword === mainPassword) {
			toast.error('New password must be different from current password');
			return;
		}

		try {
			isChangingPassword = true;

			await api.post('/user/change-password', {
				current_password: mainPassword,
				new_password: newPassword
			});

			toast.success('Password changed successfully');

			// Reset and lock settings so user re-verifies with new password
			newPassword = '';
			confirmNewPassword = '';
			handleLockSettings();
		} catch (err: any) {
			console.error('Change password error:', err);
			toast.error(err.message || 'Failed to change password');
		} finally {
			isChangingPassword = false;
		}
	}

	async function handleChangeEmail() {
		if (!newEmail) {
			toast.error('Please enter a new email address');
			return;
		}

		try {
			isChangingEmail = true;

			const res = await api.post<{ success: boolean; message: string }>('/user/change-email', {
				new_email: newEmail,
				password: mainPassword
			});

			toast.success(res.message || 'Check both your current and new email to confirm the change.');
			newEmail = '';
		} catch (err: any) {
			console.error('Change email error:', err);
			toast.error(err.message || 'Failed to start email change');
		} finally {
			isChangingEmail = false;
		}
	}

	function copyToClipboard() {
		if (!exportedNsec) return;

		navigator.clipboard.writeText(exportedNsec);
		toast.success('Copied to clipboard');
	}

	function openConfirmModal() {
		if (!newNsec) {
			toast.error('Please enter an nsec to import');
			return;
		}

		showConfirmModal = true;
	}

	async function handleChangeKey() {
		if (confirmText !== 'DELETE') {
			toast.error('Please type DELETE to confirm');
			return;
		}

		try {
			isChanging = true;

			const response = await api.post<{
				success: boolean;
				new_pubkey: string;
				message: string;
			}>('/user/change-key', {
				password: mainPassword,
				nsec: newNsec
			});

			toast.success(response.message);
			showConfirmModal = false;

			// Update current user with new pubkey and stay logged in
			setCurrentUser(response.new_pubkey, 'cookie');

			// Reset form
			newNsec = '';
			confirmText = '';

			// Optionally reload the page to refresh all data
			setTimeout(() => {
				window.location.href = '/';
			}, 2000);
		} catch (err: any) {
			console.error('Change key error:', err);
			toast.error(err.message || 'Failed to change key');
		} finally {
			isChanging = false;
		}
	}

	function handleLockSettings() {
		isPasswordVerified = false;
		mainPassword = '';
		exportedNsec = '';
	}
</script>

<svelte:head>
	<title>Account &amp; Security - {BRAND.name}</title>
</svelte:head>

<div class="security-page">
	<div class="header">
		<h1>Account &amp; Security</h1>
		<p class="subtitle">Manage your account security and Nostr keys</p>
	</div>

	{#if authMethod === 'cookie' && accountStatus?.public_key === user?.pubkey && accountStatus?.email && accountStatus.has_password === false}
		<div class="section">
			<div class="section-header">
				<h2>Set a Keycast password</h2>
				<p>Follow the link we send to your account email to set a password and enable email recovery.</p>
			</div>
			<button class="btn-primary" onclick={handleStartPasswordSetup} disabled={isStartingPasswordSetup}>
				{isStartingPasswordSetup ? 'Requesting link…' : 'Send password setup link'}
			</button>
		</div>
		{#if emailVerified}<AtprotoSettingsCard />{/if}
	{:else if !emailVerified}
		<!-- Email Not Verified Message -->
		<div class="verification-required">
			<div class="verification-icon">
				<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" fill="currentColor" viewBox="0 0 256 256">
					<path d="M224,48H32a8,8,0,0,0-8,8V192a16,16,0,0,0,16,16H216a16,16,0,0,0,16-16V56A8,8,0,0,0,224,48ZM98.71,128,40,181.81V74.19Zm11.84,10.85,12,11.05a8,8,0,0,0,10.82,0l12-11.05,58,53.15H52.57ZM157.29,128,216,74.18V181.82Z"></path>
				</svg>
			</div>
			<h2>Email Verification Required</h2>
			<p>Please verify your email address to access security settings and export your private key.</p>
			{#if accountStatus?.email}
				<p class="email-hint">A verification email was sent to <strong>{accountStatus.email}</strong></p>
			{/if}
			<a href="/" class="btn-primary">Go to Dashboard</a>
		</div>
	{:else}
	<AtprotoSettingsCard />

	{#if tikTokAvailable && authMethod === 'cookie' && accountStatus?.public_key === user?.pubkey}
		<div class="section">
			<div class="section-header">
				<h2>Sign in with TikTok</h2>
				<p>Add or remove TikTok as a way to sign in to Divine. Your profile and posting permissions stay the same.</p>
			</div>
			<a data-sveltekit-reload href="/api/oauth/tiktok" class="btn-primary">Manage TikTok sign-in</a>
		</div>
	{/if}

	<!-- Password Verification Section (Always Visible) -->
	<div class="section">
		<div class="section-header">
			<h2>🔐 Unlock Security Settings</h2>
			<p>Enter your password to access key management features</p>
		</div>

		<div class="form-container">
			{#if !isPasswordVerified}
				<div class="form-group">
					<label for="main-password">Password</label>
					<PasswordInput
						id="main-password"
						bind:value={mainPassword}
						placeholder="Enter your password"
						disabled={isVerifying}
						onkeydown={(e) => e.key === 'Enter' && handleVerifyPassword()}
					/>
				</div>

				<button
					class="btn-primary"
					onclick={handleVerifyPassword}
					disabled={isVerifying || !mainPassword}
				>
					{isVerifying ? 'Verifying...' : 'Unlock Settings'}
				</button>
			{:else}
				<div class="verified-status">
					<span>✓ Password verified - settings unlocked</span>
					<button class="btn-secondary-small" onclick={handleLockSettings}>Lock</button>
				</div>
			{/if}
		</div>
	</div>

	{#if isPasswordVerified}
		{#if accountStatus?.key_egress_blocked}
			<div class="section">
				<div class="section-header">
					<h2>🔑 Private Key Custody</h2>
					<p>
						Private key export and key replacement are disabled for this account to keep recovered
						accounts protected. You can still manage your password, email, and connected sign-in
						methods below.
					</p>
				</div>
			</div>
		{:else}
		<!-- Export Private Key Section -->
		<div class="section">
			<div class="section-header">
				<h2>🔑 Export Private Key</h2>
				<p>View and backup your Nostr private key (nsec)</p>
			</div>

			<div class="form-container">
				<button class="btn-primary" onclick={handleExportKey} disabled={isExporting}>
					{isExporting ? 'Exporting...' : 'Export Private Key'}
				</button>

			{#if exportedNsec}
				<div class="exported-key">
					<label for="exported-nsec-input">Your Private Key (nsec):</label>
					<div class="key-display">
						<input
							id="exported-nsec-input"
							type={showExportedNsec ? 'text' : 'password'}
							value={exportedNsec}
							readonly
							class="nsec-input"
						/>
							<button class="btn-icon" onclick={() => (showExportedNsec = !showExportedNsec)}>
								{showExportedNsec ? '👁️' : '👁️‍🗨️'}
							</button>
						</div>
						<button class="btn-secondary" onclick={copyToClipboard}>📋 Copy to Clipboard</button>

						<div class="warning">
							⚠️ Never share this key. Anyone with this key controls your Nostr identity.
						</div>
					</div>
				{/if}
			</div>
		</div>
		{/if}

		<!-- Change Password Section -->
		<div class="section">
			<div class="section-header">
				<h2>Change Password</h2>
				<p>Update your account password</p>
			</div>

			<div class="form-container">
				<div class="form-group">
					<label for="new-password">New Password</label>
					<PasswordInput
						id="new-password"
						bind:value={newPassword}
						placeholder="Enter new password (min 8 characters)"
						disabled={isChangingPassword}
					/>
				</div>

				<div class="form-group">
					<label for="confirm-new-password">Confirm New Password</label>
					<PasswordInput
						id="confirm-new-password"
						bind:value={confirmNewPassword}
						placeholder="Confirm new password"
						disabled={isChangingPassword}
						onkeydown={(e) => e.key === 'Enter' && handleChangePassword()}
					/>
				</div>

				<button
					class="btn-primary"
					onclick={handleChangePassword}
					disabled={isChangingPassword || !newPassword || !confirmNewPassword}
				>
					{isChangingPassword ? 'Changing Password...' : 'Change Password'}
				</button>
			</div>
		</div>

		<!-- Change Email Section -->
		<div class="section">
			<div class="section-header">
				<h2>Change Email</h2>
				<p>Update your account email. You'll confirm from both your current and new address.</p>
			</div>

			<div class="form-container">
				<div class="form-group">
					<label for="new-email">New Email Address</label>
					<input
						id="new-email"
						type="email"
						bind:value={newEmail}
						placeholder="Enter new email address"
						disabled={isChangingEmail}
						onkeydown={(e) => e.key === 'Enter' && handleChangeEmail()}
					/>
				</div>

				<button
					class="btn-primary"
					onclick={handleChangeEmail}
					disabled={isChangingEmail || !newEmail}
				>
					{isChangingEmail ? 'Sending Confirmation...' : 'Change Email'}
				</button>
			</div>
		</div>

		{#if !accountStatus?.key_egress_blocked}
		<!-- Change Private Key Section -->
		<div class="section danger-section">
			<div class="section-header">
				<h2>🔄 Change Private Key</h2>
				<p>Replace your current Nostr private key with an existing one</p>
			</div>

			<div class="danger-warning">
				<strong>⚠️ DANGER ZONE</strong>
				<p>Changing your key will:</p>
				<ul>
					<li>Delete all connected apps (bunker connections)</li>
					<li>Give you a new Nostr public key (new identity)</li>
					<li>
						Your old identity stays in teams if you backed up the old nsec (sign with NIP-07 browser
						extension)
					</li>
				</ul>
			</div>

			<div class="form-container">
				<div class="form-group">
					<label for="new-nsec">New Private Key (nsec or hex)</label>
					<input
						id="new-nsec"
						type="text"
						bind:value={newNsec}
						placeholder="nsec1... or 64-char hex"
						disabled={isChanging}
					/>
					<small style="color: var(--color-divine-text-tertiary); font-size: 0.85rem;">
						Import an existing Nostr private key. You must provide your own key.
					</small>
				</div>

				<button class="btn-danger" onclick={openConfirmModal} disabled={isChanging || !newNsec}>
					Change Private Key
				</button>
			</div>
		</div>
		{/if}
	{/if}
	{/if}
</div>

<!-- Confirmation Modal -->
{#if showConfirmModal}
	<!-- svelte-ignore a11y_click_events_have_key_events -->
	<!-- svelte-ignore a11y_no_static_element_interactions -->
	<div class="modal-overlay" onclick={() => (showConfirmModal = false)}>
		<!-- svelte-ignore a11y_click_events_have_key_events -->
		<!-- svelte-ignore a11y_no_static_element_interactions -->
		<div class="modal" onclick={(e) => e.stopPropagation()}>
			<h3>⚠️ Are you absolutely sure?</h3>
			<p>This will PERMANENTLY:</p>
			<ul>
				<li>Delete all connected apps</li>
				<li>Change your Nostr public key</li>
				<li>Cannot be undone</li>
			</ul>

			<div class="form-group">
				<label for="confirm-delete-input">Type "DELETE" to confirm:</label>
				<input id="confirm-delete-input" type="text" bind:value={confirmText} placeholder="DELETE" />
			</div>

			<div class="modal-actions">
				<button class="btn-cancel" onclick={() => (showConfirmModal = false)}>Cancel</button>
				<button
					class="btn-confirm-danger"
					onclick={handleChangeKey}
					disabled={isChanging || confirmText !== 'DELETE'}
				>
					{isChanging ? 'Changing...' : 'Yes, Change My Key'}
				</button>
			</div>
		</div>
	</div>
{/if}

<style>
	.security-page {
		max-width: 800px;
		margin: 0 auto;
		padding: 2rem 1rem;
	}

	.header {
		margin-bottom: 2rem;
	}

	.header h1 {
		font-size: 1.5rem;
		font-weight: 600;
		margin: 0 0 0.5rem 0;
		color: var(--color-divine-text);
	}

	.subtitle {
		color: var(--color-divine-text-secondary);
		font-size: 0.95rem;
		margin: 0;
	}

	.verification-required {
		background: var(--color-divine-surface);
		border: 1px solid color-mix(in srgb, var(--color-divine-warning) 30%, var(--color-divine-border));
		border-radius: 12px;
		padding: 2.5rem 1.5rem;
		text-align: center;
	}

	.verification-icon {
		color: var(--color-divine-warning);
		margin-bottom: 1.25rem;
	}

	.verification-required h2 {
		color: var(--color-divine-text);
		margin: 0 0 0.75rem 0;
		font-size: 1.25rem;
		font-weight: 600;
	}

	.verification-required p {
		color: var(--color-divine-text-secondary);
		margin: 0 0 0.75rem 0;
		max-width: 500px;
		margin-left: auto;
		margin-right: auto;
		font-size: 0.9rem;
	}

	.verification-required .email-hint {
		font-size: 0.875rem;
		margin-bottom: 1.5rem;
	}

	.verification-required .email-hint strong {
		color: var(--color-divine-text);
	}

	.verification-required .btn-primary {
		display: inline-block;
	}

	.section {
		background: var(--color-divine-surface);
		border: 1px solid var(--color-divine-border);
		border-radius: 12px;
		padding: 1.5rem;
		margin-bottom: 1.5rem;
	}

	.danger-section {
		border-color: var(--color-divine-error);
	}

	.section-header h2 {
		margin: 0 0 0.375rem 0;
		color: var(--color-divine-text);
		font-size: 1.125rem;
		font-weight: 600;
	}

	.section-header p {
		color: var(--color-divine-text-secondary);
		margin: 0 0 1.25rem 0;
		font-size: 0.875rem;
	}

	.danger-warning {
		background: color-mix(in srgb, var(--color-divine-error) 10%, var(--color-divine-bg));
		border: 1px solid color-mix(in srgb, var(--color-divine-error) 40%, transparent);
		border-radius: 8px;
		padding: 1.25rem;
		margin-bottom: 1.25rem;
	}

	.danger-warning strong {
		color: var(--color-divine-error);
		display: block;
		margin-bottom: 0.5rem;
		font-size: 0.9rem;
	}

	.danger-warning p {
		color: var(--color-divine-text-secondary);
		font-size: 0.875rem;
		margin: 0;
	}

	.danger-warning ul {
		margin: 0.5rem 0 0 1.25rem;
		color: var(--color-divine-text-secondary);
		font-size: 0.875rem;
	}

	.danger-warning li {
		margin-bottom: 0.25rem;
	}

	.form-container {
		display: flex;
		flex-direction: column;
		gap: 1rem;
	}

	.form-group {
		display: flex;
		flex-direction: column;
		gap: 0.375rem;
	}

	label {
		color: var(--color-divine-text);
		font-size: 0.875rem;
		font-weight: 500;
	}

	input[type='text'],
	input[type='password'] {
		padding: 0.625rem 0.75rem;
		background: var(--color-divine-bg);
		border: 1px solid var(--color-divine-border);
		border-radius: var(--radius-md);
		color: var(--color-divine-text);
		font-size: 0.9rem;
	}

	input:focus {
		outline: none;
		border-color: var(--color-divine-green);
	}

	input:disabled {
		opacity: 0.5;
		cursor: not-allowed;
	}

	.verified-status {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: 0.875rem 1rem;
		background: color-mix(in srgb, var(--color-divine-green) 15%, var(--color-divine-bg));
		border: 1px solid color-mix(in srgb, var(--color-divine-green) 40%, transparent);
		border-radius: var(--radius-md);
		color: var(--color-divine-green);
		font-size: 0.9rem;
	}

	.btn-primary,
	.btn-secondary,
	.btn-secondary-small,
	.btn-danger {
		padding: 0.625rem 1.25rem;
		border: none;
		border-radius: 9999px;
		font-size: 0.875rem;
		font-weight: 600;
		cursor: pointer;
		transition: all 0.2s;
	}

	.btn-secondary-small {
		padding: 0.375rem 0.875rem;
		font-size: 0.8rem;
	}

	.btn-primary {
		background: var(--color-divine-green);
		color: #fff;
	}

	.btn-primary:hover:not(:disabled) {
		background: var(--color-divine-green-dark);
	}

	.btn-secondary,
	.btn-secondary-small {
		background: var(--color-divine-muted);
		color: var(--color-divine-text);
		border: 1px solid var(--color-divine-border);
	}

	.btn-secondary:hover:not(:disabled),
	.btn-secondary-small:hover:not(:disabled) {
		background: var(--color-divine-border);
	}

	.btn-danger {
		background: var(--color-divine-error);
		color: #fff;
	}

	.btn-danger:hover:not(:disabled) {
		background: #dc2626;
	}

	button:disabled {
		opacity: 0.5;
		cursor: not-allowed;
	}

	.exported-key {
		display: flex;
		flex-direction: column;
		gap: 0.875rem;
		padding: 1.25rem;
		background: var(--color-divine-bg);
		border: 1px solid var(--color-divine-border);
		border-radius: var(--radius-md);
		margin-top: 0.75rem;
	}

	.exported-key label {
		font-size: 0.8rem;
		color: var(--color-divine-text-secondary);
	}

	.key-display {
		display: flex;
		gap: 0.5rem;
		align-items: center;
	}

	.nsec-input {
		flex: 1;
		font-family: var(--font-mono);
		font-size: 0.85rem;
	}

	.btn-icon {
		padding: 0.625rem;
		background: var(--color-divine-muted);
		border: 1px solid var(--color-divine-border);
		border-radius: var(--radius-md);
		cursor: pointer;
		font-size: 1rem;
		transition: all 0.2s;
	}

	.btn-icon:hover {
		background: var(--color-divine-border);
	}

	.warning {
		color: var(--color-divine-error);
		font-weight: 500;
		font-size: 0.875rem;
		padding: 0.875rem;
		background: color-mix(in srgb, var(--color-divine-error) 10%, var(--color-divine-bg));
		border: 1px solid color-mix(in srgb, var(--color-divine-error) 30%, transparent);
		border-radius: var(--radius-md);
		text-align: center;
	}

	.modal-overlay {
		position: fixed;
		top: 0;
		left: 0;
		right: 0;
		bottom: 0;
		background: rgba(0, 0, 0, 0.6);
		display: flex;
		align-items: center;
		justify-content: center;
		z-index: 1000;
		backdrop-filter: blur(4px);
	}

	.modal {
		background: var(--color-divine-surface);
		border: 1px solid var(--color-divine-error);
		border-radius: 16px;
		padding: 1.5rem;
		max-width: 420px;
		width: 90%;
		box-shadow: 0 20px 50px rgba(0, 0, 0, 0.3);
	}

	.modal h3 {
		margin: 0 0 0.75rem 0;
		color: var(--color-divine-error);
		font-size: 1.125rem;
		font-weight: 600;
	}

	.modal p {
		color: var(--color-divine-text-secondary);
		font-size: 0.9rem;
		margin: 0;
	}

	.modal ul {
		margin: 0.5rem 0 1rem 1.25rem;
		color: var(--color-divine-text-secondary);
		font-size: 0.875rem;
	}

	.modal-actions {
		display: flex;
		gap: 0.75rem;
		margin-top: 1.5rem;
		justify-content: flex-end;
	}

	.btn-cancel {
		padding: 0.625rem 1.25rem;
		background: transparent;
		color: var(--color-divine-text-secondary);
		border: 1px solid var(--color-divine-border);
		border-radius: 9999px;
		cursor: pointer;
		font-size: 0.875rem;
		font-weight: 500;
		transition: all 0.2s;
	}

	.btn-cancel:hover {
		background: var(--color-divine-muted);
		color: var(--color-divine-text);
	}

	.btn-confirm-danger {
		padding: 0.625rem 1.25rem;
		background: var(--color-divine-error);
		color: #fff;
		border: none;
		border-radius: 9999px;
		cursor: pointer;
		font-size: 0.875rem;
		font-weight: 600;
		transition: all 0.2s;
	}

	.btn-confirm-danger:hover:not(:disabled) {
		background: #dc2626;
	}

	.btn-confirm-danger:disabled {
		opacity: 0.5;
		cursor: not-allowed;
	}
</style>
