<?php

/**
 * Paymos Crypto Payments plugin for GLPI 10.0 and 11.0.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos;

use Throwable;

/**
 * Testable core logic and HTML form renderer for GLPI's Paymos configuration page
 * (`front/config.form.php`).
 *
 * Security invariants:
 * - Fails closed when GLPI session context is unavailable; enforces `Session::checkRight('config', UPDATE)`.
 * - Requires an explicit action key (`update` or `test_connection`) before mutating settings.
 * - Never echoes stored secrets (`api_secret`, `webhook_secret`, `webhook_secret_secondary`)
 *   into view models or HTML form inputs.
 * - Preserves existing stored secrets whenever password inputs are submitted blank.
 * - Escapes all rendered text and attributes via htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').
 */
final class ConfigHandler
{
    private ConfigStoreInterface $store;

    /** @var callable(): void */
    private $rightChecker;

    /** @var callable(array<string, string>): PaymosClient */
    private $clientFactory;

    /**
     * @param callable(): void|null $rightChecker
     * @param callable(array<string, string>): PaymosClient|null $clientFactory
     */
    public function __construct(
        ?ConfigStoreInterface $store = null,
        ?callable $rightChecker = null,
        ?callable $clientFactory = null
    ) {
        $this->store = $store ?? new GlpiConfigStore();
        $this->rightChecker = $rightChecker ?? static function (): void {
            if (!class_exists('Session') || !defined('UPDATE')) {
                throw PaymosException::fromCode(
                    403,
                    'forbidden',
                    'Forbidden',
                    'GLPI session context is required.'
                );
            }
            \Session::checkRight('config', UPDATE);
        };
        $this->clientFactory = $clientFactory ?? static function (array $config): PaymosClient {
            $timeout = filter_var(
                $config['http_timeout_seconds'] ?? (string) Constants::DEFAULT_HTTP_TIMEOUT_SECONDS,
                FILTER_VALIDATE_INT,
                [
                    'options' => [
                        'min_range' => Constants::MIN_HTTP_TIMEOUT_SECONDS,
                        'max_range' => Constants::MAX_HTTP_TIMEOUT_SECONDS,
                    ],
                ]
            );

            return new PaymosClient(
                $config['api_key'] ?? '',
                $config['api_secret'] ?? '',
                $config['project_id'] ?? '',
                is_int($timeout) ? $timeout : Constants::DEFAULT_HTTP_TIMEOUT_SECONDS
            );
        };
    }

    /**
     * Recover raw unsanitized POST input on GLPI < 11.0.0 where inc/includes.php
     * HTML/DB-sanitizes $_POST in place (which would corrupt secrets containing
     * characters such as &, <, >, ', ", or \).
     *
     * @param array<string, mixed> $post
     * @param array<string, mixed>|null $upost
     * @return array<string, mixed>
     */
    public static function extractRawPost(
        array $post,
        ?array $upost = null,
        ?string $glpiVersion = null
    ): array {
        if ($post === []) {
            return [];
        }

        $effectiveVersion = $glpiVersion ?? (defined('GLPI_VERSION') ? (string) GLPI_VERSION : null);
        if ($effectiveVersion !== null && version_compare($effectiveVersion, '11.0.0', '<')) {
            if ($upost !== null) {
                return $upost;
            }
            if (class_exists('\\Glpi\\Toolbox\\Sanitizer') && method_exists('\\Glpi\\Toolbox\\Sanitizer', 'unsanitize')) {
                $unsanitized = \Glpi\Toolbox\Sanitizer::unsanitize($post);
                if (is_array($unsanitized)) {
                    return $unsanitized;
                }
            }
        }

        return $post;
    }

    /**
     * Resolve plugin form action and public webhook endpoint URLs across GLPI 10
     * (including `/marketplace/paymos/` installs via Plugin::getWebDir()) and GLPI 11+.
     *
     * @return array{form_action:string, webhook_url:string}
     */
    public static function resolvePluginUrls(
        string $rootDoc,
        string $urlBase,
        ?string $glpiVersion = null
    ): array {
        $effectiveVersion = $glpiVersion ?? (defined('GLPI_VERSION') ? (string) GLPI_VERSION : null);
        if (
            $effectiveVersion !== null
            && version_compare($effectiveVersion, '11.0.0', '<')
            && class_exists('Plugin')
            && method_exists('Plugin', 'getWebDir')
        ) {
            $relDir = rtrim((string) \Plugin::getWebDir(Constants::PLUGIN_KEY, true, false), '/');
            $fullDir = rtrim((string) \Plugin::getWebDir(Constants::PLUGIN_KEY, true, true), '/');

            return [
                'form_action' => $relDir . '/front/config.form.php',
                'webhook_url' => $fullDir . '/front/webhook.php',
            ];
        }

        $cleanRoot = rtrim($rootDoc, '/');
        $cleanBase = rtrim($urlBase, '/');

        return [
            'form_action' => $cleanRoot . '/plugins/' . Constants::PLUGIN_KEY . '/front/config.form.php',
            'webhook_url' => $cleanBase . '/plugins/' . Constants::PLUGIN_KEY . '/front/webhook.php',
        ];
    }

    /**
     * Enforce GLPI configuration update permission.
     */
    public function enforceAccess(): void
    {
        ($this->rightChecker)();
    }

    /**
     * Build a client configured from stored GLPI plugin settings.
     */
    public function buildClientFromConfig(): PaymosClient
    {
        return ($this->clientFactory)($this->store->getValues());
    }

    /**
     * Build a safe view model for rendering the admin settings form.
     * Stored secret values are NEVER returned; only boolean presence indicators are exposed.
     *
     * @return array{
     *     api_base_url: string,
     *     api_key: string,
     *     api_key_mode: string,
     *     project_id: string,
     *     default_currency: string,
     *     webhook_tolerance_seconds: int,
     *     http_timeout_seconds: int,
     *     customer_fee_percent: int,
     *     has_api_secret: bool,
     *     has_webhook_secret: bool,
     *     has_webhook_secret_secondary: bool
     * }
     */
    public function getViewModel(): array
    {
        $config = $this->store->getValues();
        $apiKey = trim($config['api_key'] ?? '');

        $tolerance = filter_var(
            $config['webhook_tolerance_seconds'] ?? (string) Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 0, 'max_range' => Constants::MAX_WEBHOOK_TOLERANCE_SECONDS]]
        );
        $timeout = filter_var(
            $config['http_timeout_seconds'] ?? (string) Constants::DEFAULT_HTTP_TIMEOUT_SECONDS,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => Constants::MIN_HTTP_TIMEOUT_SECONDS, 'max_range' => Constants::MAX_HTTP_TIMEOUT_SECONDS]]
        );
        $feePercent = filter_var(
            $config['customer_fee_percent'] ?? '0',
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 0, 'max_range' => 100]]
        );
        $currency = strtoupper(trim($config['default_currency'] ?? Constants::DEFAULT_CURRENCY));
        if (!Constants::isSupportedPricingCurrency($currency)) {
            $currency = Constants::DEFAULT_CURRENCY;
        }

        return [
            'api_base_url'                 => Constants::API_BASE_URL,
            'api_key'                      => $apiKey,
            'api_key_mode'                 => self::detectApiKeyMode($apiKey),
            'project_id'                   => trim($config['project_id'] ?? ''),
            'default_currency'             => $currency,
            'webhook_tolerance_seconds'    => is_int($tolerance) ? $tolerance : Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            'http_timeout_seconds'         => is_int($timeout) ? $timeout : Constants::DEFAULT_HTTP_TIMEOUT_SECONDS,
            'customer_fee_percent'         => is_int($feePercent) ? $feePercent : 0,
            'has_api_secret'               => trim($config['api_secret'] ?? '') !== '',
            'has_webhook_secret'           => trim($config['webhook_secret'] ?? '') !== '',
            'has_webhook_secret_secondary' => trim($config['webhook_secret_secondary'] ?? '') !== '',
        ];
    }

    /**
     * Process a POST submission from GLPI's configuration form.
     *
     * @param array<string, mixed> $post
     * @return array{
     *     saved: bool,
     *     flash: array{level:string, message:string},
     *     validation_errors: list<string>,
     *     view: array<string, mixed>
     * }
     */
    public function handlePost(array $post): array
    {
        $this->enforceAccess();

        if (isset($post['test_connection'])) {
            return $this->handleConnectionTest();
        }

        if (!isset($post['update'])) {
            return [
                'saved'             => false,
                'flash'             => [
                    'level'   => 'warning',
                    'message' => 'No configuration action was specified; existing settings were not modified.',
                ],
                'validation_errors' => [],
                'view'              => $this->getViewModel(),
            ];
        }

        $validationErrors = [];
        $toPersist = [];

        $apiKey = self::readString($post, 'api_key');
        if ($apiKey !== '') {
            if (preg_match('/^(?:pk|rk)_(?:live|test)_[A-Za-z0-9._-]{4,128}$/', $apiKey) !== 1) {
                $validationErrors[] = 'API key must use a canonical Paymos prefix (pk_live_*, pk_test_*, rk_live_*, or rk_test_*) with no spaces.';
            }
        }
        $toPersist['api_key'] = $apiKey;

        $projectId = self::readString($post, 'project_id');
        if ($projectId !== '' && preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $projectId) !== 1) {
            $validationErrors[] = 'Project ID must be 4-128 alphanumeric, underscore, or hyphen characters.';
        }
        $toPersist['project_id'] = $projectId;

        $defaultCurrency = strtoupper(self::readString($post, 'default_currency', Constants::DEFAULT_CURRENCY));
        if (!Constants::isSupportedPricingCurrency($defaultCurrency)) {
            $validationErrors[] = 'Default currency must be one of the 45 supported ISO 4217 fiat currencies or 5 supported Paymos assets.';
        } else {
            $toPersist['default_currency'] = $defaultCurrency;
        }

        $rawTolerance = $post['webhook_tolerance_seconds'] ?? (string) Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
        $tolerance = is_bool($rawTolerance) ? false : filter_var(
            $rawTolerance,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 0, 'max_range' => Constants::MAX_WEBHOOK_TOLERANCE_SECONDS]]
        );
        if (!is_int($tolerance)) {
            $validationErrors[] = 'Webhook tolerance must be an integer between 0 and ' . Constants::MAX_WEBHOOK_TOLERANCE_SECONDS . ' seconds.';
        } else {
            $toPersist['webhook_tolerance_seconds'] = (string) $tolerance;
        }

        $rawTimeout = $post['http_timeout_seconds'] ?? (string) Constants::DEFAULT_HTTP_TIMEOUT_SECONDS;
        $timeout = is_bool($rawTimeout) ? false : filter_var(
            $rawTimeout,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => Constants::MIN_HTTP_TIMEOUT_SECONDS, 'max_range' => Constants::MAX_HTTP_TIMEOUT_SECONDS]]
        );
        if (!is_int($timeout)) {
            $validationErrors[] = 'HTTP timeout must be an integer between ' . Constants::MIN_HTTP_TIMEOUT_SECONDS . ' and ' . Constants::MAX_HTTP_TIMEOUT_SECONDS . ' seconds.';
        } else {
            $toPersist['http_timeout_seconds'] = (string) $timeout;
        }

        $rawFee = $post['customer_fee_percent'] ?? '0';
        $feePercent = is_bool($rawFee) ? false : filter_var(
            $rawFee,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 0, 'max_range' => 100]]
        );
        if (!is_int($feePercent)) {
            $validationErrors[] = 'Payer fee pass-through must be an integer between 0 and 100.';
        } else {
            $toPersist['customer_fee_percent'] = (string) $feePercent;
        }

        // Secret fields: preserve existing stored values when submitted blank unless explicit clear checkbox is checked.
        $secretSpecs = [
            'api_secret'               => ['clear_field' => 'clear_api_secret', 'label' => 'API secret'],
            'webhook_secret'           => ['clear_field' => 'clear_webhook_secret', 'label' => 'Primary webhook secret'],
            'webhook_secret_secondary' => ['clear_field' => 'clear_webhook_secret_secondary', 'label' => 'Secondary webhook secret'],
        ];

        foreach ($secretSpecs as $key => $spec) {
            $rawSecret = isset($post[$key]) && is_string($post[$key]) ? $post[$key] : '';
            $clearRequested = isset($post[$spec['clear_field']]) && (string) $post[$spec['clear_field']] === '1';

            if ($clearRequested) {
                $toPersist[$key] = '';
                continue;
            }

            if ($rawSecret === '') {
                // Blank input intentionally preserves existing stored secret.
                continue;
            }

            if (preg_match('/[\x00-\x1F\x7F\s]/', $rawSecret) === 1) {
                $validationErrors[] = $spec['label'] . ' must not contain whitespace or control characters.';
                continue;
            }

            $toPersist[$key] = $rawSecret;
        }

        // Validate environment prefix parity across effective post-save api_key and webhook secrets.
        $existing = $this->store->getValues();
        $effectiveApiKey = $toPersist['api_key'];
        $effectivePrimaryWebhookSecret = array_key_exists('webhook_secret', $toPersist)
            ? $toPersist['webhook_secret']
            : trim($existing['webhook_secret'] ?? '');
        $effectiveSecondaryWebhookSecret = array_key_exists('webhook_secret_secondary', $toPersist)
            ? $toPersist['webhook_secret_secondary']
            : trim($existing['webhook_secret_secondary'] ?? '');

        $apiKeyIsTest = WebhookVerifier::inferApiKeyIsTest($effectiveApiKey);
        $primaryWebhookIsTest = WebhookVerifier::inferWebhookSecretIsTest($effectivePrimaryWebhookSecret);
        $secondaryWebhookIsTest = WebhookVerifier::inferWebhookSecretIsTest($effectiveSecondaryWebhookSecret);

        if ($apiKeyIsTest !== null && $primaryWebhookIsTest !== null && $apiKeyIsTest !== $primaryWebhookIsTest) {
            $validationErrors[] = 'Primary webhook secret environment prefix (whsec_live_* / whsec_test_*) conflicts with the configured API key environment.';
        }
        if ($apiKeyIsTest !== null && $secondaryWebhookIsTest !== null && $apiKeyIsTest !== $secondaryWebhookIsTest) {
            $validationErrors[] = 'Secondary webhook secret environment prefix (whsec_live_* / whsec_test_*) conflicts with the configured API key environment.';
        }
        if (
            $primaryWebhookIsTest !== null
            && $secondaryWebhookIsTest !== null
            && $primaryWebhookIsTest !== $secondaryWebhookIsTest
        ) {
            $validationErrors[] = 'Primary and secondary webhook secret environment prefixes (whsec_live_* / whsec_test_*) must match.';
        }

        if ($validationErrors !== []) {
            return [
                'saved'             => false,
                'flash'             => [
                    'level'   => 'warning',
                    'message' => 'Configuration could not be saved. Review the validation notices below.',
                ],
                'validation_errors' => $validationErrors,
                'view'              => $this->getViewModel(),
            ];
        }

        try {
            $this->store->setValues($toPersist);
        } catch (PaymosException $e) {
            return [
                'saved'             => false,
                'flash'             => [
                    'level'   => 'danger',
                    'message' => 'Configuration could not be saved (' . $e->problem->code . ').',
                ],
                'validation_errors' => [],
                'view'              => $this->getViewModel(),
            ];
        }

        return [
            'saved'             => true,
            'flash'             => [
                'level'   => 'success',
                'message' => 'Paymos configuration saved.',
            ],
            'validation_errors' => [],
            'view'              => $this->getViewModel(),
        ];
    }

    /**
     * Render the GLPI Paymos configuration form with strict HTML escaping and zero secret echo.
     *
     * @param array<string, mixed> $viewModel
     * @param array{level:string, message:string}|null $flash
     * @param list<string> $validationErrors
     */
    public static function renderFormHtml(
        array $viewModel,
        string $formAction,
        string $csrfToken = '',
        string $webhookUrl = '',
        ?array $flash = null,
        array $validationErrors = []
    ): string {
        $e = static fn(string $val): string => htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        $apiKey = (string) ($viewModel['api_key'] ?? '');
        $apiKeyMode = (string) ($viewModel['api_key_mode'] ?? 'unconfigured');
        $projectId = (string) ($viewModel['project_id'] ?? '');
        $defaultCurrency = (string) ($viewModel['default_currency'] ?? Constants::DEFAULT_CURRENCY);
        $tolerance = (int) ($viewModel['webhook_tolerance_seconds'] ?? Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS);
        $timeout = (int) ($viewModel['http_timeout_seconds'] ?? Constants::DEFAULT_HTTP_TIMEOUT_SECONDS);
        $feePercent = (int) ($viewModel['customer_fee_percent'] ?? 0);
        $hasApiSecret = (bool) ($viewModel['has_api_secret'] ?? false);
        $hasWebhookSecret = (bool) ($viewModel['has_webhook_secret'] ?? false);
        $hasWebhookSecretSecondary = (bool) ($viewModel['has_webhook_secret_secondary'] ?? false);
        $apiBaseUrl = (string) ($viewModel['api_base_url'] ?? Constants::API_BASE_URL);

        $html = '<div class="paymos-config-container" style="max-width: 900px; margin: 1.5rem auto;">';

        if ($flash !== null) {
            $alertClass = match ($flash['level']) {
                'success' => 'alert-success',
                'warning' => 'alert-warning',
                default   => 'alert-danger',
            };
            $html .= '<div class="alert ' . $alertClass . '" role="alert">'
                . $e($flash['message'])
                . '</div>';
        }

        if ($validationErrors !== []) {
            $html .= '<div class="alert alert-warning" role="alert"><ul>';
            foreach ($validationErrors as $msg) {
                $html .= '<li>' . $e($msg) . '</li>';
            }
            $html .= '</ul></div>';
        }

        $html .= '<form method="post" action="' . $e($formAction) . '" autocomplete="off">';
        if ($csrfToken !== '') {
            $html .= '<input type="hidden" name="_glpi_csrf_token" value="' . $e($csrfToken) . '">';
        }

        $html .= '<table class="tab_cadre_fixe">';
        $html .= '<tr><th colspan="2">Paymos Crypto Payments — Configuration</th></tr>';

        $html .= '<tr class="tab_bg_1">'
            . '<td><strong>API Endpoint</strong></td>'
            . '<td><code>' . $e($apiBaseUrl) . '</code> '
            . '<small>(shared by Production <code>pk_live_*</code> and Sandbox <code>pk_test_*</code> keys; detected mode: <strong>' . $e($apiKeyMode) . '</strong>)</small>'
            . '</td></tr>';

        if ($webhookUrl !== '') {
            $html .= '<tr class="tab_bg_1">'
                . '<td><strong>Webhook Endpoint URL</strong></td>'
                . '<td><code>' . $e($webhookUrl) . '</code></td>'
                . '</tr>';
        }

        $html .= '<tr class="tab_bg_1">'
            . '<td><label for="paymos_api_key">API Key</label></td>'
            . '<td><input type="text" id="paymos_api_key" name="api_key" class="form-control" '
            . 'value="' . $e($apiKey) . '" placeholder="pk_live_... or pk_test_..." autocomplete="off"></td>'
            . '</tr>';

        $html .= self::renderSecretRow(
            'api_secret',
            'clear_api_secret',
            'API Secret',
            $hasApiSecret
        );

        $html .= '<tr class="tab_bg_1">'
            . '<td><label for="paymos_project_id">Project ID</label></td>'
            . '<td><input type="text" id="paymos_project_id" name="project_id" class="form-control" '
            . 'value="' . $e($projectId) . '" placeholder="prj_..."></td>'
            . '</tr>';

        $html .= self::renderSecretRow(
            'webhook_secret',
            'clear_webhook_secret',
            'Primary Webhook Secret',
            $hasWebhookSecret
        );

        $html .= self::renderSecretRow(
            'webhook_secret_secondary',
            'clear_webhook_secret_secondary',
            'Secondary Webhook Secret (24h Rotation)',
            $hasWebhookSecretSecondary
        );

        $html .= '<tr class="tab_bg_1">'
            . '<td><label for="paymos_default_currency">Default Invoice Currency</label></td>'
            . '<td><select id="paymos_default_currency" name="default_currency" class="form-select">';

        $html .= '<optgroup label="Stablecoins (4)">';
        foreach (Constants::STABLECOIN_ASSETS as $asset) {
            $selected = ($defaultCurrency === $asset) ? ' selected' : '';
            $html .= '<option value="' . $e($asset) . '"' . $selected . '>' . $e($asset) . '</option>';
        }
        $html .= '</optgroup>';

        $html .= '<optgroup label="Gold-Backed Asset (1)">';
        foreach (Constants::GOLD_BACKED_ASSETS as $asset) {
            $selected = ($defaultCurrency === $asset) ? ' selected' : '';
            $html .= '<option value="' . $e($asset) . '"' . $selected . '>' . $e($asset) . '</option>';
        }
        $html .= '</optgroup>';

        $html .= '<optgroup label="ISO 4217 Fiat Currencies (45)">';
        foreach (array_keys(Constants::FIAT_CURRENCY_MINOR_UNITS) as $fiat) {
            $selected = ($defaultCurrency === $fiat) ? ' selected' : '';
            $html .= '<option value="' . $e($fiat) . '"' . $selected . '>' . $e($fiat) . '</option>';
        }
        $html .= '</optgroup>';
        $html .= '</select></td></tr>';

        $html .= '<tr class="tab_bg_1">'
            . '<td><label for="paymos_webhook_tolerance">Webhook Replay Tolerance (seconds)</label></td>'
            . '<td><input type="number" id="paymos_webhook_tolerance" name="webhook_tolerance_seconds" class="form-control" '
            . 'min="0" max="' . Constants::MAX_WEBHOOK_TOLERANCE_SECONDS . '" value="' . $e((string) $tolerance) . '"></td>'
            . '</tr>';

        $html .= '<tr class="tab_bg_1">'
            . '<td><label for="paymos_http_timeout">HTTP Timeout (seconds)</label></td>'
            . '<td><input type="number" id="paymos_http_timeout" name="http_timeout_seconds" class="form-control" '
            . 'min="' . Constants::MIN_HTTP_TIMEOUT_SECONDS . '" max="' . Constants::MAX_HTTP_TIMEOUT_SECONDS . '" value="' . $e((string) $timeout) . '"></td>'
            . '</tr>';

        $html .= '<tr class="tab_bg_1">'
            . '<td><label for="paymos_customer_fee_percent">Payer Fee Pass-Through (%)</label></td>'
            . '<td><input type="number" id="paymos_customer_fee_percent" name="customer_fee_percent" class="form-control" '
            . 'min="0" max="100" value="' . $e((string) $feePercent) . '"></td>'
            . '</tr>';

        $html .= '<tr class="tab_bg_2"><td colspan="2" class="center">'
            . '<button type="submit" name="update" value="1" class="btn btn-primary me-2">Save Configuration</button>'
            . '<button type="submit" name="test_connection" value="1" class="btn btn-secondary">Test API Connection (GET /v1/time)</button>'
            . '</td></tr>';

        $html .= '</table></form></div>';

        return $html;
    }

    /**
     * @return array{
     *     saved: bool,
     *     flash: array{level:string, message:string},
     *     validation_errors: list<string>,
     *     view: array<string, mixed>
     * }
     */
    private function handleConnectionTest(): array
    {
        try {
            $client = $this->buildClientFromConfig();
            $timeResponse = $client->getTime();
            $serverTime = 'ok';
            foreach (['server_time', 'unix', 'timestamp'] as $timeField) {
                if (isset($timeResponse[$timeField]) && is_scalar($timeResponse[$timeField])) {
                    $serverTime = (string) $timeResponse[$timeField];
                    break;
                }
            }

            return [
                'saved'             => false,
                'flash'             => [
                    'level'   => 'success',
                    'message' => 'Connected to ' . Constants::API_BASE_URL . '/v1/time (server time: ' . $serverTime . ').',
                ],
                'validation_errors' => [],
                'view'              => $this->getViewModel(),
            ];
        } catch (PaymosException $e) {
            return [
                'saved'             => false,
                'flash'             => [
                    'level'   => 'danger',
                    'message' => 'Paymos API connectivity check failed (' . $e->problem->code . ').',
                ],
                'validation_errors' => [],
                'view'              => $this->getViewModel(),
            ];
        } catch (Throwable) {
            return [
                'saved'             => false,
                'flash'             => [
                    'level'   => 'danger',
                    'message' => 'Paymos API connectivity check failed due to an unexpected transport failure.',
                ],
                'validation_errors' => [],
                'view'              => $this->getViewModel(),
            ];
        }
    }

    private static function renderSecretRow(
        string $fieldName,
        string $clearFieldName,
        string $label,
        bool $isConfigured
    ): string {
        $e = static fn(string $val): string => htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $statusText = $isConfigured ? 'Configured (leave blank to keep existing)' : 'Not configured';
        $placeholder = $isConfigured ? 'Leave blank to keep stored secret' : 'Enter secret value';

        $html = '<tr class="tab_bg_1">'
            . '<td><label for="paymos_' . $e($fieldName) . '">' . $e($label) . '</label>'
            . '<br><small>' . $e($statusText) . '</small></td>'
            . '<td><input type="password" id="paymos_' . $e($fieldName) . '" name="' . $e($fieldName) . '" '
            . 'class="form-control" value="" placeholder="' . $e($placeholder) . '" autocomplete="new-password">';

        if ($isConfigured) {
            $html .= '<label style="display:inline-block;margin-top:0.25rem;">'
                . '<input type="checkbox" name="' . $e($clearFieldName) . '" value="1"> Clear stored secret</label>';
        }

        $html .= '</td></tr>';

        return $html;
    }

    private static function detectApiKeyMode(string $apiKey): string
    {
        if (str_starts_with($apiKey, 'pk_live_') || str_starts_with($apiKey, 'rk_live_')) {
            return 'live';
        }
        if (str_starts_with($apiKey, 'pk_test_') || str_starts_with($apiKey, 'rk_test_')) {
            return 'sandbox';
        }

        return 'unconfigured';
    }

    /**
     * @param array<string, mixed> $post
     */
    private static function readString(array $post, string $key, string $default = ''): string
    {
        if (!isset($post[$key]) || !is_string($post[$key])) {
            return $default;
        }

        return trim($post[$key]);
    }
}
