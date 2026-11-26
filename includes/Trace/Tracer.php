<?php
/**
 * Records where every byte of one page came from.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Trace;

defined( 'ABSPATH' ) || exit;

/**
 * Records where every byte of one page came from.
 *
 * Byte-level attribution of one of this site's own front-end pages: which file
 * echoed which part of the HTML a visitor receives.
 *
 * **Why this exists.** "Something on this site loads Google Fonts" is a fact an
 * outside crawler can establish in one request. *Which* plugin or theme adds
 * the tag is the question that has to be answered before anybody can remove it,
 * and it is invisible from the WordPress admin: the tag is almost always
 * enqueued from PHP, by one of forty plugins, and nothing on any screen says
 * which. This class answers it, and generalizes to "where does this line of
 * HTML come from?" for anything else.
 *
 * **How.** `ob_start( $callback, 1 )` — chunk size one — invokes the callback
 * synchronously on **every individual output operation**, while the code that
 * produced it is still on the call stack. Literal HTML between `?>` and `<?php`
 * in a template is such an operation, attributed to that file and that line. So
 * a `debug_backtrace()` inside the callback, walked past this class's own
 * frames, names the exact `file:line` behind every chunk of the response.
 *
 * **The tracer never mutates output.** It returns every chunk unchanged and
 * injects nothing — no markers, no HTML comments. All attribution travels
 * out-of-band as byte offsets plus metadata. The page the loopback client
 * receives is byte-for-byte the page a visitor would have received, which is
 * the only thing that makes the offsets mean anything.
 *
 * **Two blind spots, both reported rather than papered over.**
 *
 * 1. *Nested output buffers launder attribution.* Code that does
 *    `ob_start(); …; echo ob_get_clean();` — shortcode capture, whole-page
 *    cache and minify plugins — collapses everything inside it to the single
 *    line that flushed the buffer. This class does not fight that: the result
 *    is one enormous region, which is obvious in the per-file byte summary the
 *    hub renders, and an honest wrong-looking answer is better than a
 *    confidently invented one.
 * 2. *A page served before plugins load never arms the tracer at all.* An
 *    `advanced-cache.php` drop-in answers from its own cache at
 *    `wp-settings.php` line ~99, and this file is not loaded until ~581. The
 *    trigger detects that (no result was stored) and reports
 *    `tracer => never_ran` rather than an empty attribution — "we found
 *    nothing" and "we could not look" must never read the same. The
 *    cache-buster query argument the trigger adds makes it rare.
 *
 * **Asset attribution is a second, independent layer.** A
 * `<link href="https://fonts.googleapis.com/…">` tag is echoed by *core*
 * (`class.wp-styles.php`), so the byte tracer alone would answer "WordPress",
 * which is true and useless. `wrap_hooks()` therefore also wraps every callback
 * registered on the four hooks a front-end page is built out of and diffs the
 * style/script queues around each one, so the tag can be attributed to whatever
 * *enqueued* it.
 *
 * **Resource hints are a third case and needed their own diff.** A
 * `<link rel="preconnect" href="https://fonts.gstatic.com">` is in neither
 * dependency queue — nothing enqueues it — and it too is echoed by core, from
 * `wp_resource_hints()`. What produced it is a callback on the
 * `wp_resource_hints` *filter*, several hooks earlier, adding a URL to a list.
 * So `HINT_FILTERS` are wrapped as well and the returned list is diffed against
 * the received one; the added URLs join the same `assets` table the styles and
 * scripts land in. That matters more than it sounds: the preconnect is the tag
 * the webfont scan flags under the LG München ruling, and "which plugin adds
 * it" was the one question this feature existed to answer and could not.
 */
class Tracer {

	/**
	 * Accepted trace-token shape: 32 lowercase hex characters, exactly.
	 *
	 * The same rule (and the same `\A`/`\z` anchors rather than `^`/`$`, which
	 * would also accept a trailing newline) as `Client\Auth::NONCE_PATTERN`, for
	 * the same reason: the value becomes part of a transient key, so its shape
	 * has to be one we chose.
	 */
	const TOKEN_PATTERN = '/\A[a-f0-9]{32}\z/';

	/** Transient prefix for a minted, not-yet-consumed trace token. */
	const TOKEN_PREFIX = 'bulw_trace_';

	/** Transient prefix for a finished trace's result. */
	const RESULT_PREFIX = 'bulw_trace_result_';

	/** Seconds a token, and a stored result, live for. */
	const TTL = 120;

	/**
	 * Largest number of regions recorded for one page.
	 *
	 * Past this the byte offsets keep being counted — the total must stay
	 * truthful — but nothing more is stored, and the result says so. A page
	 * producing more distinct file:line regions than this is one nobody is going
	 * to read the tail of anyway.
	 */
	const MAX_REGIONS = 20000;

	/** Hooks whose callbacks are wrapped for asset and span attribution. */
	const WRAPPED_HOOKS = array( 'wp_enqueue_scripts', 'wp_head', 'wp_body_open', 'wp_footer' );

	/**
	 * Filters that decide the page's resource hints, and the `rel` each carries.
	 *
	 * A `<link rel="preconnect" href="https://fonts.gstatic.com">` is the single
	 * most consequential tag the webfont scan finds, and until now it was the one
	 * tag a trace could say least about. It is not enqueued, so it is in neither
	 * dependency queue; it is echoed by `wp_resource_hints()` — *core* — so the
	 * byte tracer correctly answers "WordPress" and correctly answers nothing an
	 * agency can act on. The plugin that wanted the hint added it by filtering a
	 * list of URLs several hooks earlier, and that filter callback is the answer.
	 *
	 * `wp_resource_hints` passes the relation type as its second argument, so
	 * one wrapper covers dns-prefetch, preconnect, prefetch and prerender.
	 * `wp_preload_resources` (WP 6.1+) is a separate filter carrying whole hint
	 * arrays rather than URLs, which is why it is listed with its own rel and
	 * handled as a shape of its own in `record_hints()`.
	 *
	 * @var array<string,string>
	 */
	const HINT_FILTERS = array(
		'wp_resource_hints'    => '',
		'wp_preload_resources' => 'preload',
	);

	/**
	 * The armed tracer for this request, if any.
	 *
	 * @var Tracer|null
	 */
	private static $instance = null;

	/**
	 * Token this trace was armed with. Already consumed; kept only to key the
	 * result transient.
	 *
	 * @var string
	 */
	private $token = '';

	/**
	 * Bytes emitted so far. Counted even once recording has stopped.
	 *
	 * @var int
	 */
	private $offset = 0;

	/**
	 * Absolute file paths, interned. Values are indexes into self::$paths.
	 *
	 * @var array<string,int>
	 */
	private $file_index = array();

	/**
	 * Interned paths in index order.
	 *
	 * @var array<int,string>
	 */
	private $paths = array();

	/**
	 * Closed regions: `array( offset, length, file_index|null, line )`.
	 *
	 * @var array<int,array>
	 */
	private $regions = array();

	/**
	 * Whether recording stopped at self::MAX_REGIONS.
	 *
	 * @var bool
	 */
	private $regions_truncated = false;

	/**
	 * File index of the region currently being extended, or null for "no file".
	 *
	 * @var int|null
	 */
	private $open_file = null;

	/**
	 * Line number of the region currently being extended.
	 *
	 * @var int
	 */
	private $open_line = 0;

	/**
	 * Byte offset the open region starts at.
	 *
	 * @var int
	 */
	private $open_start = 0;

	/**
	 * Bytes in the open region. Zero means there is no open region.
	 *
	 * @var int
	 */
	private $open_length = 0;

	/**
	 * Per-callback output spans collected by wrap_hooks().
	 *
	 * @var array<int,array>
	 */
	private $hook_spans = array();

	/**
	 * Enqueued styles/scripts and the callback that enqueued each.
	 *
	 * @var array<int,array>
	 */
	private $assets = array();

	/**
	 * Start of the traced request, from microtime().
	 *
	 * @var float
	 */
	private $started_at = 0.0;

	/**
	 * Constructor.
	 *
	 * @param string $token Validated, already-consumed trace token.
	 */
	private function __construct( $token ) {
		$this->token      = $token;
		$this->started_at = microtime( true );
	}

	/**
	 * Arm the tracer for this request, if the header carries a live token.
	 *
	 * Called from the plugin's main file at load time — the earliest point any
	 * of this plugin's code runs, and therefore the earliest point a buffer can
	 * be opened. Everything about it is written to be harmless when it fails:
	 * this runs on a customer's front end, on a request an anonymous visitor
	 * could in principle make, and a tracer that can break a page is a tracer
	 * that must not ship. The whole body is wrapped, in the spirit of
	 * `Plugin::safe_init()`.
	 *
	 * The token is validated by shape *before* it is used to build a transient
	 * key, and the transient is deleted **before** the page renders — so a token
	 * is single-use even if the page then fatals.
	 *
	 * @param string $token Raw `X-JGM-Trace` header value.
	 * @return bool Whether the tracer was armed.
	 */
	public static function maybe_arm( $token ) {
		try {
			if ( null !== self::$instance ) {
				return false;
			}

			$token = (string) $token;
			if ( 1 !== preg_match( self::TOKEN_PATTERN, $token ) ) {
				return false;
			}

			if ( false === get_transient( self::TOKEN_PREFIX . $token ) ) {
				return false;
			}

			// Consumed before anything is rendered: a page that dies halfway
			// through must not leave a token somebody can re-use.
			delete_transient( self::TOKEN_PREFIX . $token );

			$tracer         = new self( $token );
			self::$instance = $tracer;

			ob_start( array( $tracer, 'capture' ), 1 );
			add_action( 'template_redirect', array( $tracer, 'wrap_hooks' ), PHP_INT_MIN );

			return true;
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * The armed tracer for this request, or null.
	 *
	 * @return Tracer|null
	 */
	public static function instance() {
		return self::$instance;
	}

	/**
	 * Bytes emitted so far. The unit every span and region is expressed in.
	 *
	 * @return int
	 */
	public function offset() {
		return $this->offset;
	}

	/**
	 * Output-buffer callback. Attributes one chunk and returns it unchanged.
	 *
	 * **Nothing in here may produce output, open a buffer, translate a string or
	 * call into WordPress.** It runs inside PHP's output layer on every single
	 * echo of the request, so it is pure PHP and as short as it can be made. The
	 * one exception is the final phase, which persists the result — legal
	 * because it produces no output, and done here rather than on `shutdown`
	 * because WordPress' own `shutdown` action echoes too, and that output has
	 * to be attributed like any other.
	 *
	 * @param string $chunk One output operation's bytes.
	 * @param int    $phase Bitmask of PHP_OUTPUT_HANDLER_* flags.
	 * @return string The chunk, unchanged.
	 */
	public function capture( $chunk, $phase ) {
		try {
			$length = strlen( $chunk );

			if ( $length > 0 ) {
				$file = null;
				$line = 0;

				// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- the call stack *is* the measurement here: it is the only thing that says which file echoed this chunk. Depth-capped and argument-free.
				$frames = debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 8 );
				foreach ( $frames as $frame ) {
					if ( ! isset( $frame['file'] ) ) {
						continue;
					}
					if ( __FILE__ === $frame['file'] ) {
						continue;
					}
					$file = $this->intern( $frame['file'] );
					$line = isset( $frame['line'] ) ? (int) $frame['line'] : 0;
					break;
				}

				if ( $this->open_length > 0 && $file === $this->open_file && $line === $this->open_line ) {
					$this->open_length += $length;
				} else {
					$this->close_region();
					$this->open_file   = $file;
					$this->open_line   = $line;
					$this->open_start  = $this->offset;
					$this->open_length = $length;
				}

				$this->offset += $length;
			}

			if ( $phase & PHP_OUTPUT_HANDLER_FINAL ) {
				$this->close_region();
				$this->store();
			}
		} catch ( \Throwable $e ) {
			// A tracer that can break a page is worse than no tracer. Whatever
			// went wrong, the visitor's bytes still leave here untouched.
			$this->open_length = 0;
		}

		return $chunk;
	}

	/**
	 * Wrap every callback on the hooks a front-end page is assembled from.
	 *
	 * Runs at `template_redirect` on priority PHP_INT_MIN — after every plugin
	 * and theme has registered its callbacks, and before any of the four hooks
	 * fires. Each callback is replaced *in place* by a closure that calls the
	 * original and records what happened around it: which style and script
	 * handles appeared in the queues, and which bytes of the response the call
	 * produced.
	 *
	 * **Accepted limitation:** the callable is replaced *under its original
	 * array key*, so `remove_action()` — which unsets by key, not by comparing
	 * callables — still finds it. What no longer holds is anything that reads
	 * the registered callable back out of `$wp_filter` and compares it: such
	 * code sees the wrapper. That is rare, harmless (the original still runs,
	 * with its own arguments and its own return value), and only ever happens
	 * on a request carrying a live trace token.
	 *
	 * @return void
	 */
	public function wrap_hooks() {
		try {
			global $wp_filter;

			if ( ! is_array( $wp_filter ) ) {
				return;
			}

			$hooks = array_merge( self::WRAPPED_HOOKS, array_keys( self::HINT_FILTERS ) );

			foreach ( $hooks as $hook ) {
				if ( ! isset( $wp_filter[ $hook ] ) || ! isset( $wp_filter[ $hook ]->callbacks ) ) {
					continue;
				}
				$is_hint = isset( self::HINT_FILTERS[ $hook ] );

				foreach ( $wp_filter[ $hook ]->callbacks as $priority => $entries ) {
					if ( ! is_array( $entries ) ) {
						continue;
					}
					foreach ( $entries as $id => $entry ) {
						if ( ! isset( $entry['function'] ) || ! is_callable( $entry['function'] ) ) {
							continue;
						}
						$wp_filter[ $hook ]->callbacks[ $priority ][ $id ]['function'] = $this->wrap(
							$entry['function'],
							(string) $hook,
							$priority,
							$is_hint
						);
					}
				}
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * The compact result of this trace, as the trigger request reads it back.
	 *
	 * Deliberately raw: absolute paths and index references only. Turning those
	 * into components, names and versions needs `get_plugins()` and
	 * `wp_get_theme()`, and none of that may run on the traced request — see
	 * `Trace_Manager`, which does it on the trigger side.
	 *
	 * @return array
	 */
	public function result() {
		return array(
			'files'             => $this->paths,
			'regions'           => $this->regions,
			'regions_truncated' => $this->regions_truncated,
			'hook_spans'        => $this->hook_spans,
			'assets'            => $this->assets,
			'bytes'             => $this->offset,
			'duration_ms'       => (int) round( ( microtime( true ) - $this->started_at ) * 1000 ),
			'generated_at'      => time(),
		);
	}

	/**
	 * Wrap one registered callback.
	 *
	 * @param callable   $original Callback as registered.
	 * @param string     $hook     Hook name.
	 * @param int|string $priority Priority it is registered at.
	 * @param bool       $is_hint  Whether this is a resource-hint *filter* whose
	 *                             return value is the thing worth diffing.
	 * @return \Closure
	 */
	private function wrap( $original, $hook, $priority, $is_hint = false ) {
		$tracer = $this;
		$owner  = self::owner_of( $original );

		if ( $is_hint ) {
			return function () use ( $tracer, $original, $hook, $priority, $owner ) {
				return $tracer->run_wrapped_hint( $original, $hook, $priority, $owner, func_get_args() );
			};
		}

		return function () use ( $tracer, $original, $hook, $priority, $owner ) {
			return $tracer->run_wrapped( $original, $hook, $priority, $owner, func_get_args() );
		};
	}

	/**
	 * Call one wrapped callback and record what it did.
	 *
	 * Public only because the wrapping closure has to reach it; nothing else
	 * calls this.
	 *
	 * @param callable   $original Callback as registered.
	 * @param string     $hook     Hook name.
	 * @param int|string $priority Priority it is registered at.
	 * @param array      $owner    Owning file/line/name, from self::owner_of().
	 * @param array      $args     Arguments the hook passed.
	 * @return mixed Whatever the original callback returned.
	 */
	public function run_wrapped( $original, $hook, $priority, array $owner, array $args ) {
		$styles_before  = self::queue_of( 'wp_styles' );
		$scripts_before = self::queue_of( 'wp_scripts' );
		$start          = $this->offset;

		$returned = call_user_func_array( $original, $args );

		try {
			$this->record_span( $hook, $priority, $owner, $start );
			$this->record_assets( 'style', 'wp_styles', $styles_before, $hook, $priority, $owner );
			$this->record_assets( 'script', 'wp_scripts', $scripts_before, $hook, $priority, $owner );
		} catch ( \Throwable $e ) {
			// Bookkeeping is never worth a broken page: the callback has
			// already run and its result is what the site needs.
			return $returned;
		}

		return $returned;
	}

	/**
	 * Call one wrapped resource-hint filter and record what it added.
	 *
	 * Public for the same reason as `run_wrapped()`: the wrapping closure has to
	 * reach it.
	 *
	 * **The return value is the recording, and it must survive intact.** A
	 * filter's job is to produce a value, and a bookkeeping mistake that dropped
	 * or reshaped it would remove somebody's preconnect from the page — the
	 * tracer changing the page it is describing, which is the one thing this
	 * feature may never do. So the original's return value is captured first,
	 * handed back unmodified, and everything between is inside a try/catch that
	 * returns it anyway.
	 *
	 * @param callable   $original Callback as registered.
	 * @param string     $hook     Filter name.
	 * @param int|string $priority Priority it is registered at.
	 * @param array      $owner    Owning file/line/name, from self::owner_of().
	 * @param array      $args     Arguments the filter passed.
	 * @return mixed Whatever the original callback returned.
	 */
	public function run_wrapped_hint( $original, $hook, $priority, array $owner, array $args ) {
		$before = isset( $args[0] ) && is_array( $args[0] ) ? $args[0] : array();

		$returned = call_user_func_array( $original, $args );

		try {
			$relation = self::HINT_FILTERS[ $hook ];
			if ( '' === $relation ) {
				// `wp_resource_hints` is called once per relation type and is
				// handed it as its second argument. A callback registered with
				// `accepted_args = 1` still gets it here, because the *filter*
				// passes it — only the callback was told not to look.
				$relation = isset( $args[1] ) && is_string( $args[1] ) ? $args[1] : 'resource-hint';
			}
			$this->record_hints(
				$relation,
				$before,
				is_array( $returned ) ? $returned : array(),
				$hook,
				$priority,
				$owner
			);
		} catch ( \Throwable $e ) {
			return $returned;
		}

		return $returned;
	}

	/**
	 * Record every resource hint a filter callback added.
	 *
	 * Compared by *URL*, not by array position: plenty of callbacks reorder or
	 * deduplicate the list they are handed, and a positional diff would report
	 * every one of those as having added everything.
	 *
	 * A hint's entry is either a bare URL string or an array with an `href` —
	 * the shape `wp_resource_hints()` itself accepts, so both have to be read.
	 * `wp_preload_resources` only ever carries the array form.
	 *
	 * These land in the same `assets` table as styles and scripts rather than a
	 * list of their own. The hub renders that table as "what this page pulls in
	 * and who asked for it", which is exactly what a preconnect is; giving hints
	 * their own list would mean the row an agency is hunting for is the one row
	 * not in the table they are looking at.
	 *
	 * @param string     $relation Relation type: preconnect, dns-prefetch, ...
	 * @param array      $before   The list as the callback received it.
	 * @param array      $after    The list as the callback returned it.
	 * @param string     $hook     Filter name.
	 * @param int|string $priority Priority.
	 * @param array      $owner    Owning file/line/name.
	 * @return void
	 */
	private function record_hints( $relation, array $before, array $after, $hook, $priority, array $owner ) {
		$had = array();
		foreach ( $before as $entry ) {
			$url = self::hint_url( $entry );
			if ( '' !== $url ) {
				$had[ $url ] = true;
			}
		}

		foreach ( $after as $entry ) {
			$url = self::hint_url( $entry );
			if ( '' === $url || isset( $had[ $url ] ) ) {
				continue;
			}
			$had[ $url ] = true;

			$this->assets[] = array(
				// The handle is the URL: a hint has no handle, and a blank one
				// would render as an unnamed row in the hub's asset table.
				'handle'   => $url,
				'kind'     => 'hint',
				'rel'      => (string) $relation,
				'src'      => $url,
				'hook'     => $hook,
				'priority' => is_numeric( $priority ) ? (int) $priority : (string) $priority,
				'file'     => null === $owner['file'] ? null : $this->intern( $owner['file'] ),
				'line'     => $owner['line'],
			);
		}
	}

	/**
	 * The URL of one resource-hint entry, or `''` if it carries none.
	 *
	 * @param mixed $entry String URL, or an array with an `href`.
	 * @return string
	 */
	private static function hint_url( $entry ) {
		if ( is_string( $entry ) ) {
			return trim( $entry );
		}
		if ( is_array( $entry ) && isset( $entry['href'] ) && is_string( $entry['href'] ) ) {
			return trim( $entry['href'] );
		}
		return '';
	}

	/**
	 * Record the byte span one callback produced.
	 *
	 * @param string     $hook     Hook name.
	 * @param int|string $priority Priority.
	 * @param array      $owner    Owning file/line/name.
	 * @param int        $start    Byte offset before the callback ran.
	 * @return void
	 */
	private function record_span( $hook, $priority, array $owner, $start ) {
		$length = $this->offset - $start;
		if ( $length <= 0 ) {
			return;
		}

		$this->hook_spans[] = array(
			'hook'     => $hook,
			'priority' => is_numeric( $priority ) ? (int) $priority : (string) $priority,
			'callback' => $owner['name'],
			'file'     => null === $owner['file'] ? null : $this->intern( $owner['file'] ),
			'line'     => $owner['line'],
			'start'    => $start,
			'length'   => $length,
		);
	}

	/**
	 * Record every handle a callback added to one of the two queues.
	 *
	 * The `src` is resolved **here**, while the registry is in the state the
	 * callback left it in and while WordPress is fully loaded — nothing but
	 * pure assembly may run at output-buffer-final time.
	 *
	 * @param string     $kind     'style' or 'script'.
	 * @param string     $name     Global holding the dependency registry.
	 * @param array      $before   Queue contents before the callback ran.
	 * @param string     $hook     Hook name.
	 * @param int|string $priority Priority.
	 * @param array      $owner    Owning file/line/name.
	 * @return void
	 */
	private function record_assets( $kind, $name, array $before, $hook, $priority, array $owner ) {
		$added = array_diff( self::queue_of( $name ), $before );
		if ( ! $added ) {
			return;
		}

		$registry = isset( $GLOBALS[ $name ] ) ? $GLOBALS[ $name ] : null;

		foreach ( $added as $handle ) {
			$src = '';
			if ( is_object( $registry ) && isset( $registry->registered[ $handle ]->src ) ) {
				$src = (string) $registry->registered[ $handle ]->src;
			}

			$this->assets[] = array(
				'handle'   => (string) $handle,
				'kind'     => $kind,
				'src'      => $src,
				'hook'     => $hook,
				'priority' => is_numeric( $priority ) ? (int) $priority : (string) $priority,
				'file'     => null === $owner['file'] ? null : $this->intern( $owner['file'] ),
				'line'     => $owner['line'],
			);
		}
	}

	/**
	 * The handles currently queued in one dependency registry.
	 *
	 * Reads the global rather than calling `wp_styles()`/`wp_scripts()`, which
	 * would *instantiate* the registry as a side effect. A queue that does not
	 * exist yet is empty, which is the true answer.
	 *
	 * @param string $name Global variable name.
	 * @return array
	 */
	private static function queue_of( $name ) {
		if ( ! isset( $GLOBALS[ $name ] ) || ! is_object( $GLOBALS[ $name ] ) ) {
			return array();
		}
		$queue = isset( $GLOBALS[ $name ]->queue ) ? $GLOBALS[ $name ]->queue : array();
		return is_array( $queue ) ? $queue : array();
	}

	/**
	 * Where a callback is defined, and what to call it.
	 *
	 * Reflection is the only way to ask: a callback is a name or an object, and
	 * neither carries its file. An internal function has no file at all, which
	 * is reported as `null` rather than guessed at.
	 *
	 * @param callable $callback Callback as registered.
	 * @return array{file:string|null,line:int,name:string}
	 */
	private static function owner_of( $callback ) {
		$name    = 'closure';
		$reflect = null;

		try {
			if ( is_string( $callback ) ) {
				$name    = $callback;
				$reflect = false === strpos( $callback, '::' )
					? new \ReflectionFunction( $callback )
					: new \ReflectionMethod( $callback );
			} elseif ( is_array( $callback ) && 2 === count( $callback ) ) {
				$class   = is_object( $callback[0] ) ? get_class( $callback[0] ) : (string) $callback[0];
				$name    = $class . '::' . (string) $callback[1];
				$reflect = new \ReflectionMethod( $callback[0], $callback[1] );
			} elseif ( $callback instanceof \Closure ) {
				$reflect = new \ReflectionFunction( $callback );
			} elseif ( is_object( $callback ) ) {
				$name    = get_class( $callback ) . '::__invoke';
				$reflect = new \ReflectionMethod( $callback, '__invoke' );
			}
		} catch ( \Throwable $e ) {
			$reflect = null;
		}

		$file = null;
		$line = 0;
		if ( null !== $reflect ) {
			$found = $reflect->getFileName();
			if ( is_string( $found ) && '' !== $found ) {
				$file = $found;
				$line = (int) $reflect->getStartLine();
			}
		}

		return array(
			'file' => $file,
			'line' => $line,
			'name' => $name,
		);
	}

	/**
	 * Close the region currently being extended, if any.
	 *
	 * Past self::MAX_REGIONS nothing more is stored, but the offsets keep
	 * moving: a truncated region list beside a truthful byte total is readable,
	 * and a truncated total is not.
	 *
	 * @return void
	 */
	private function close_region() {
		if ( $this->open_length <= 0 ) {
			return;
		}

		if ( count( $this->regions ) < self::MAX_REGIONS ) {
			$this->regions[] = array(
				$this->open_start,
				$this->open_length,
				$this->open_file,
				$this->open_line,
			);
		} else {
			$this->regions_truncated = true;
		}

		$this->open_length = 0;
	}

	/**
	 * Intern one absolute file path and return its index.
	 *
	 * Paths are stored raw and normalized on the trigger side: this runs on
	 * every output operation of the page, and `wp_normalize_path()` on each of
	 * tens of thousands of chunks would be the most expensive thing here.
	 *
	 * @param string $path Absolute path as PHP reported it.
	 * @return int
	 */
	private function intern( $path ) {
		if ( isset( $this->file_index[ $path ] ) ) {
			return $this->file_index[ $path ];
		}

		$index                     = count( $this->paths );
		$this->paths[]             = $path;
		$this->file_index[ $path ] = $index;

		return $index;
	}

	/**
	 * Persist the result for the trigger request to collect.
	 *
	 * @return void
	 */
	private function store() {
		set_transient( self::RESULT_PREFIX . $this->token, $this->result(), self::TTL );
	}
}
