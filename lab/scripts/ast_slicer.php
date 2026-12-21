<?php
/**
 * Swamp Fence — Real 2-Pass WordPress PHP AST Indexer (nikic/php-parser v5/v4).
 *
 * Usage inside container (or host PHP 8.1+ with nikic/php-parser):
 *   php /sf-scripts/ast_slicer.php <plugin_directory> [--include-vendor]
 *
 * Outputs canonical JSON to STDOUT containing:
 *   - symbols: functions, class methods, closures, and risky top-level file scripts
 *              with source code, input sources, security guards, sensitive sinks, and call edges
 *   - entrypoints: wp_ajax_*, wp_ajax_nopriv_*, register_rest_route, admin_post_*,
 *                  lifecycle hooks, shortcodes, and unguarded direct-access PHP files
 *   - parse_errors: non-fatal syntax errors collected without aborting whole-plugin analysis
 */

declare(strict_types=1);

error_reporting(E_ALL & ~E_DEPRECATED);
ini_set('memory_limit', '1024M');

$autoloadCandidates = array_filter([
    getenv('SF_PHP_PARSER_AUTOLOAD') ?: null,
    '/opt/sf-tools/vendor/autoload.php',
    __DIR__ . '/../../vendor/autoload.php',
]);

$loaded = false;
foreach ($autoloadCandidates as $candidate) {
    if (is_string($candidate) && is_file($candidate)) {
        require_once $candidate;
        $loaded = true;
        break;
    }
}

if (!$loaded || !class_exists(\PhpParser\ParserFactory::class)) {
    fwrite(STDERR, json_encode([
        'ok' => false,
        'error' => 'nikic/php-parser autoload.php not found in /opt/sf-tools/vendor or SF_PHP_PARSER_AUTOLOAD',
    ]) . "\n");
    exit(2);
}

use PhpParser\ErrorHandler\Collecting as CollectingErrorHandler;
use PhpParser\Node;
use PhpParser\Node\Arg;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;
use PhpParser\Node\Stmt;
use PhpParser\ParserFactory;

if ($argc < 2) {
    fwrite(STDERR, "Usage: php ast_slicer.php <plugin_dir> [--include-vendor]\n");
    exit(2);
}

$pluginRoot = realpath($argv[1]);
if ($pluginRoot === false || !is_dir($pluginRoot)) {
    fwrite(STDERR, json_encode(['ok' => false, 'error' => "Plugin directory not found: {$argv[1]}"]) . "\n");
    exit(2);
}
$pluginRoot = rtrim(str_replace('\\', '/', $pluginRoot), '/');
$includeVendor = in_array('--include-vendor', array_slice($argv, 2), true);

$factory = new ParserFactory();
if (method_exists($factory, 'createForNewestSupportedVersion')) {
    $parser = $factory->createForNewestSupportedVersion();
} else {
    /** @phpstan-ignore-next-line */
    $parser = $factory->create(1);
}

// Collect first-party PHP files deterministically
$skipDirs = ['.git', 'node_modules', 'tests', 'test', '.svn'];
if (!$includeVendor) {
    $skipDirs[] = 'vendor';
}

$phpFiles = [];
$dirIter = new RecursiveDirectoryIterator($pluginRoot, FilesystemIterator::SKIP_DOTS);
$filterIter = new RecursiveCallbackFilterIterator(
    $dirIter,
    static function (SplFileInfo $current) use ($skipDirs): bool {
        if ($current->isDir()) {
            return !in_array(strtolower($current->getFilename()), $skipDirs, true);
        }
        return true;
    }
);

foreach (new RecursiveIteratorIterator($filterIter) as $fileInfo) {
    /** @var SplFileInfo $fileInfo */
    if (!$fileInfo->isFile()) {
        continue;
    }
    $ext = strtolower(pathinfo($fileInfo->getFilename(), PATHINFO_EXTENSION));
    if (!in_array($ext, ['php', 'inc', 'phtml'], true)) {
        continue;
    }
    if ($fileInfo->getSize() > 2 * 1024 * 1024) {
        continue;
    }
    $fullPath = str_replace('\\', '/', $fileInfo->getPathname());
    $relPath  = ltrim(substr($fullPath, strlen($pluginRoot)), '/');
    $phpFiles[$relPath] = $fullPath;
}
ksort($phpFiles);

/**
 * Shared index tables populated in Pass 1 and queried in Pass 2.
 */
final class SF_PluginIndex {
    /** @var array<string, array<string, mixed>> rel_file => ['stmts' => Node[], 'lines' => string[]] */
    public array $parsedFiles = [];

    /** @var array<int, array<string, mixed>> */
    public array $parseErrors = [];

    /** @var array<string, string> fqcn => parent_fqcn */
    public array $classExtends = [];

    /** @var array<string, array<int, string>> short_class_lower => [fqcn, ...] */
    public array $shortClassMap = [];

    /** @var array<string, array<string, string>> fqcn => [const_name => scalar_str] */
    public array $classConstants = [];

    /** @var array<string, string> global_const_name => scalar_str */
    public array $globalConstants = [];

    /** @var array<string, array<string, string>> fqcn => [prop_name => target_fqcn] */
    public array $propertyTypes = [];

    /** @var array<string, bool> symbol_id => true */
    public array $knownSymbols = [];

    /** @var array<string, array<int, string>> lower_method_or_fn => [symbol_id, ...] */
    public array $shortCallableMap = [];

    /** @var array<string, array<string, mixed>> symbol_id => SymbolRecord */
    public array $symbols = [];

    /** @var array<int, array<string, mixed>> */
    public array $entrypoints = [];

    /** @var array<int, array<string, mixed>> */
    public array $hookEmitters = [];

    /** @var array<int, array<string, mixed>> */
    public array $hookListeners = [];

    /** @var array<int, array<string, mixed>> */
    public array $adminPages = [];

    /** @var array<string, string> cron_hook_name => scheduling_function */
    public array $cronHooks = [];

    public function registerSymbolDeclaration(string $symbolId, string $shortName): void {
        $this->knownSymbols[$symbolId] = true;
        $key = strtolower($shortName);
        if (!isset($this->shortCallableMap[$key]) || !in_array($symbolId, $this->shortCallableMap[$key], true)) {
            $this->shortCallableMap[$key][] = $symbolId;
        }
    }
}

$index = new SF_PluginIndex();

/**
 * Resolve a Name node against current namespace and `use` import aliases.
 *
 * @param array<string, string> $useMap
 */
function sf_resolve_name(Node\Name $name, string $namespace, array $useMap, ?string $currentClass = null): string {
    $raw = $name->toString();
    $low = strtolower($raw);
    if (in_array($low, ['self', 'static'], true) && $currentClass !== null) {
        return $currentClass;
    }
    if ($low === 'parent' && $currentClass !== null) {
        return 'parent::' . $currentClass;
    }
    if ($name instanceof Node\Name\FullyQualified) {
        return ltrim($raw, '\\');
    }
    $parts = explode('\\', $raw);
    $firstKey = strtolower($parts[0]);
    if (isset($useMap[$firstKey])) {
        $parts[0] = $useMap[$firstKey];
        return implode('\\', $parts);
    }
    return $namespace !== '' ? ($namespace . '\\' . $raw) : $raw;
}

/**
 * Evaluate static scalar / constant / concatenated string expressions.
 *
 * @param array<string, mixed> $ctx
 */
function sf_eval_string(?Expr $expr, SF_PluginIndex $idx, array $ctx): ?string {
    if ($expr === null) {
        return null;
    }
    if ($expr instanceof Scalar\String_) {
        return $expr->value;
    }
    if ($expr instanceof Scalar\Int_ || (class_exists('PhpParser\Node\Scalar\LNumber') && $expr instanceof Scalar\LNumber)) {
        return (string) $expr->value;
    }
    if ($expr instanceof Scalar\MagicConst\Class_) {
        return $ctx['class'] ?? '';
    }
    if ($expr instanceof Expr\ConstFetch) {
        $cname = $expr->name->toString();
        $low = strtolower($cname);
        if ($low === 'true') {
            return 'true';
        }
        if ($low === 'false') {
            return 'false';
        }
        if ($low === 'null') {
            return 'null';
        }
        return $idx->globalConstants[$cname] ?? null;
    }
    if ($expr instanceof Expr\ClassConstFetch && $expr->name instanceof Node\Identifier) {
        $constName = $expr->name->toString();
        $targetClass = null;
        if ($expr->class instanceof Node\Name) {
            $targetClass = sf_resolve_name($expr->class, $ctx['ns'], $ctx['use'], $ctx['class']);
        }
        if ($constName === 'class' && $targetClass !== null) {
            return $targetClass;
        }
        if ($targetClass !== null && isset($idx->classConstants[$targetClass][$constName])) {
            return $idx->classConstants[$targetClass][$constName];
        }
        return null;
    }
    if ($expr instanceof Expr\BinaryOp\Concat) {
        $l = sf_eval_string($expr->left, $idx, $ctx);
        $r = sf_eval_string($expr->right, $idx, $ctx);
        if ($l === null && $r === null) {
            return null;
        }
        return ($l ?? '{*}') . ($r ?? '{*}');
    }
    if (property_exists($expr, 'parts') && is_array($expr->parts)) {
        // InterpolatedString / Encapsed ("wp_ajax_{$prefix}_save")
        $buf = '';
        foreach ($expr->parts as $part) {
            if ($part instanceof Node\InterpolatedStringPart || $part instanceof Scalar\EncapsedStringPart) {
                $buf .= $part->value;
            } else {
                $buf .= '{*}';
            }
        }
        return $buf;
    }
    return null;
}

// ============================================================================
// PASS 1: Parse files, index namespaces, use aliases, classes, constants, & functions
// ============================================================================

/**
 * @param Node[]               $stmts
 * @param array<string, mixed> $ctx
 */
function sf_pass1_walk(array $stmts, SF_PluginIndex $idx, array $ctx): void {
    foreach ($stmts as $stmt) {
        if ($stmt instanceof Stmt\Namespace_) {
            $subCtx = $ctx;
            $subCtx['ns'] = $stmt->name ? $stmt->name->toString() : '';
            $subCtx['use'] = [];
            sf_pass1_walk($stmt->stmts, $idx, $subCtx);
            continue;
        }
        if ($stmt instanceof Stmt\Use_ && $stmt->type === Stmt\Use_::TYPE_NORMAL) {
            foreach ($stmt->uses as $u) {
                $alias = $u->getAlias()->toString();
                $idx->parsedFiles[$ctx['file']]['has_use'] = true;
                $ctx['use'][strtolower($alias)] = ltrim($u->name->toString(), '\\');
            }
            continue;
        }
        if ($stmt instanceof Stmt\GroupUse) {
            $prefix = ltrim($stmt->prefix->toString(), '\\');
            foreach ($stmt->uses as $u) {
                if ($stmt->type === Stmt\Use_::TYPE_NORMAL || $u->type === Stmt\Use_::TYPE_NORMAL) {
                    $alias = $u->getAlias()->toString();
                    $ctx['use'][strtolower($alias)] = $prefix . '\\' . ltrim($u->name->toString(), '\\');
                }
            }
            continue;
        }
        if ($stmt instanceof Stmt\Const_) {
            foreach ($stmt->consts as $c) {
                $val = sf_eval_string($c->value, $idx, $ctx);
                if ($val !== null) {
                    $gname = $ctx['ns'] !== '' ? ($ctx['ns'] . '\\' . $c->name->toString()) : $c->name->toString();
                    $idx->globalConstants[$gname] = $val;
                    $idx->globalConstants[$c->name->toString()] = $val;
                }
            }
            continue;
        }
        if ($stmt instanceof Stmt\Expression && $stmt->expr instanceof Expr\FuncCall && $stmt->expr->name instanceof Node\Name) {
            if (strtolower($stmt->expr->name->toString()) === 'define' && count($stmt->expr->args) >= 2) {
                $a0 = $stmt->expr->args[0];
                $a1 = $stmt->expr->args[1];
                if ($a0 instanceof Arg && $a1 instanceof Arg) {
                    $k = sf_eval_string($a0->value, $idx, $ctx);
                    $v = sf_eval_string($a1->value, $idx, $ctx);
                    if ($k !== null && $v !== null) {
                        $idx->globalConstants[$k] = $v;
                    }
                }
            }
        }
        if ($stmt instanceof Stmt\Function_) {
            $fnShort = $stmt->name->toString();
            $fnFq = $ctx['ns'] !== '' ? ($ctx['ns'] . '\\' . $fnShort) : $fnShort;
            $idx->registerSymbolDeclaration($fnFq, $fnShort);
            continue;
        }
        if ($stmt instanceof Stmt\Class_ || $stmt instanceof Stmt\Trait_) {
            if ($stmt->name === null) {
                continue;
            }
            $short = $stmt->name->toString();
            $fqcn = $ctx['ns'] !== '' ? ($ctx['ns'] . '\\' . $short) : $short;
            $idx->shortClassMap[strtolower($short)][] = $fqcn;

            if ($stmt instanceof Stmt\Class_ && $stmt->extends !== null) {
                $idx->classExtends[$fqcn] = sf_resolve_name($stmt->extends, $ctx['ns'], $ctx['use'], $fqcn);
            }

            $clsCtx = $ctx;
            $clsCtx['class'] = $fqcn;

            foreach ($stmt->stmts as $member) {
                if ($member instanceof Stmt\ClassConst) {
                    foreach ($member->consts as $cc) {
                        $cval = sf_eval_string($cc->value, $idx, $clsCtx);
                        if ($cval !== null) {
                            $idx->classConstants[$fqcn][$cc->name->toString()] = $cval;
                        }
                    }
                } elseif ($member instanceof Stmt\Property) {
                    if ($member->type instanceof Node\Name) {
                        $propType = sf_resolve_name($member->type, $ctx['ns'], $ctx['use'], $fqcn);
                        foreach ($member->props as $p) {
                            $idx->propertyTypes[$fqcn][$p->name->toString()] = $propType;
                        }
                    }
                } elseif ($member instanceof Stmt\ClassMethod) {
                    $mName = $member->name->toString();
                    $idx->registerSymbolDeclaration($fqcn . '::' . $mName, $mName);

                    // Index PHP 8 promoted constructor properties & `$this->prop = new TargetClass()`
                    if (strtolower($mName) === '__construct') {
                        foreach ($member->params as $param) {
                            if ($param->flags !== 0 && $param->type instanceof Node\Name && $param->var instanceof Expr\Variable && is_string($param->var->name)) {
                                $idx->propertyTypes[$fqcn][$param->var->name] = sf_resolve_name($param->type, $ctx['ns'], $ctx['use'], $fqcn);
                            }
                        }
                        foreach ($member->stmts ?? [] as $cStmt) {
                            if (
                                $cStmt instanceof Stmt\Expression
                                && $cStmt->expr instanceof Expr\Assign
                                && $cStmt->expr->var instanceof Expr\PropertyFetch
                                && $cStmt->expr->var->var instanceof Expr\Variable
                                && $cStmt->expr->var->var->name === 'this'
                                && $cStmt->expr->var->name instanceof Node\Identifier
                                && $cStmt->expr->expr instanceof Expr\New_
                                && $cStmt->expr->expr->class instanceof Node\Name
                            ) {
                                $pName = $cStmt->expr->var->name->toString();
                                $idx->propertyTypes[$fqcn][$pName] = sf_resolve_name(
                                    $cStmt->expr->expr->class,
                                    $ctx['ns'],
                                    $ctx['use'],
                                    $fqcn
                                );
                            }
                        }
                    }
                }
            }
            continue;
        }
        // Recurse into top-level `if (!class_exists(...))` wrappers constantly used by WordPress plugins
        if ($stmt instanceof Stmt\If_) {
            sf_pass1_walk($stmt->stmts, $idx, $ctx);
            foreach ($stmt->elseifs as $ei) {
                sf_pass1_walk($ei->stmts, $idx, $ctx);
            }
            if ($stmt->else !== null) {
                sf_pass1_walk($stmt->else->stmts, $idx, $ctx);
            }
        }
    }
}

foreach ($phpFiles as $relPath => $fullPath) {
    $code = @file_get_contents($fullPath);
    if (!is_string($code)) {
        continue;
    }
    $errHandler = new CollectingErrorHandler();
    $stmts = $parser->parse($code, $errHandler);
    foreach ($errHandler->getErrors() as $err) {
        $index->parseErrors[] = [
            'file' => $relPath,
            'line' => $err->getStartLine(),
            'message' => $err->getRawMessage(),
        ];
    }
    if (!is_array($stmts)) {
        continue;
    }
    $lines = preg_split("/\r\n|\n|\r/", $code) ?: [];
    $index->parsedFiles[$relPath] = [
        'stmts' => $stmts,
        'lines' => $lines,
    ];
    sf_pass1_walk($stmts, $index, [
        'file' => $relPath,
        'ns' => '',
        'use' => [],
        'class' => null,
    ]);
}

// ============================================================================
// PASS 2: Symbol Body Analysis (Sources, Guards, Sinks, Calls) & Entrypoints
// ============================================================================

const SF_SUPERGLOBAL_INPUTS = ['_GET', '_POST', '_REQUEST', '_FILES', '_COOKIE'];

const SF_HIGH_PRIV_PR_H_CAPS = [
    'manage_options',
    'activate_plugins',
    'edit_plugins',
    'install_plugins',
    'delete_plugins',
    'update_plugins',
    'edit_users',
    'create_users',
    'delete_users',
    'promote_users',
    'manage_network',
    'manage_network_options',
    'update_core',
    'edit_theme_options',
    'switch_themes',
    'edit_others_posts',
    'edit_others_pages',
    'delete_others_posts',
    'delete_others_pages',
    'moderate_comments',
    'manage_categories',
    'unfiltered_html',
    'publish_pages',
    'edit_pages',
    'edit_private_posts',
    'read_private_posts',
    'manage_woocommerce',
    'edit_shop_orders',
    'import',
    'export',
];

const SF_STRONG_ADMIN_CAPS = [
    'manage_options',
    'activate_plugins',
    'edit_plugins',
    'install_plugins',
    'delete_plugins',
    'update_plugins',
    'edit_users',
    'create_users',
    'delete_users',
    'promote_users',
    'manage_network',
    'manage_network_options',
    'update_core',
    'edit_theme_options',
    'switch_themes',
];

/**
 * Extract line slice from parsed file lines (1-indexed inclusive).
 */
function sf_slice_source(SF_PluginIndex $idx, string $relFile, int $startLine, int $endLine, int $maxLines = 450): string {
    $lines = $idx->parsedFiles[$relFile]['lines'] ?? [];
    if (empty($lines) || $startLine < 1) {
        return '';
    }
    $s = max(1, $startLine);
    $e = min(count($lines), max($s, $endLine));
    $out = [];
    $limitEnd = min($e, $s + $maxLines - 1);
    for ($ln = $s; $ln <= $limitEnd; $ln++) {
        $out[] = sprintf('%4d | %s', $ln, $lines[$ln - 1]);
    }
    if ($e > $limitEnd) {
        $out[] = sprintf(' ... | [truncated %d lines; use symbol expansion if needed]', $e - $limitEnd);
    }
    return implode("\n", $out);
}

/**
 * Resolve class + method pair against Pass 1 class hierarchy and short-name index.
 */
function sf_resolve_method_symbol(SF_PluginIndex $idx, ?string $classHint, string $methodName): string {
    if ($classHint !== null && $classHint !== '') {
        if (strpos($classHint, 'parent::') === 0) {
            $child = substr($classHint, strlen('parent::'));
            $classHint = $idx->classExtends[$child] ?? $child;
        }
        $cursor = $classHint;
        $visited = [];
        while ($cursor !== '' && !isset($visited[$cursor])) {
            $visited[$cursor] = true;
            $candidate = $cursor . '::' . $methodName;
            if (isset($idx->knownSymbols[$candidate])) {
                return $candidate;
            }
            // Try short-class resolution if $cursor wasn't fully namespace-qualified
            $shortKey = strtolower($cursor);
            if (isset($idx->shortClassMap[$shortKey]) && count($idx->shortClassMap[$shortKey]) === 1) {
                $fq = $idx->shortClassMap[$shortKey][0];
                if (isset($idx->knownSymbols[$fq . '::' . $methodName])) {
                    return $fq . '::' . $methodName;
                }
            }
            $cursor = $idx->classExtends[$cursor] ?? '';
        }
        return $classHint . '::' . $methodName;
    }

    $mKey = strtolower($methodName);
    if (isset($idx->shortCallableMap[$mKey]) && count($idx->shortCallableMap[$mKey]) === 1) {
        return $idx->shortCallableMap[$mKey][0];
    }
    return $methodName;
}

/**
 * Resolve a function call name against current namespace and global plugin index.
 */
function sf_resolve_function_symbol(SF_PluginIndex $idx, string $rawName, string $ns): string {
    $clean = ltrim($rawName, '\\');
    if ($ns !== '' && isset($idx->knownSymbols[$ns . '\\' . $clean])) {
        return $ns . '\\' . $clean;
    }
    if (isset($idx->knownSymbols[$clean])) {
        return $clean;
    }
    $low = strtolower($clean);
    if (isset($idx->shortCallableMap[$low]) && count($idx->shortCallableMap[$low]) === 1) {
        return $idx->shortCallableMap[$low][0];
    }
    return $clean;
}

/**
 * Forward declaration: analyzes a body of statements and registers a symbol record.
 *
 * @param Node[]               $stmts
 * @param array<string, mixed> $ctx
 */
function sf_analyze_callable_body(
    string $symbolId,
    string $kind,
    string $relFile,
    int $startLine,
    int $endLine,
    array $stmts,
    SF_PluginIndex $idx,
    array $ctx
): void {
    $sources = [];
    $guards  = [];
    $sinks   = [];
    $calls   = [];
    $flags   = [];
    $nonceGenerators = [];

    /** @var array<string, bool> Local tracking of variables assigned from `$wpdb->prepare(...)` */
    $preparedVars = [];
    // Narrow tracker: was this variable assigned the RESULT of a prepare()/absint()/intval() call?
    // (A plain string literal is not a prepare result, so `$out = ''; $out .= 'css';` must never raise
    //  POST_PREPARE_SQL_CONCAT - that used to flag every string concatenation in every function.)
    $preparedCallVars = [];
    /** @var array<string, string> Local tracking of `$var = new ClassName(...)` */
    $localClassVars = [];

    $checkExprIsPrepare = static function (?Expr $e) use (&$preparedVars): bool {
        if ($e === null) {
            return false;
        }
        if ($e instanceof Expr\MethodCall && $e->name instanceof Node\Identifier && strtolower($e->name->toString()) === 'prepare') {
            return true;
        }
        if ($e instanceof Expr\FuncCall && $e->name instanceof Node\Name && in_array(strtolower($e->name->toString()), ['absint', 'intval'], true)) {
            return true;
        }
        if ($e instanceof Scalar\String_ || $e instanceof Scalar\Int_) {
            return true;
        }
        if ($e instanceof Expr\Variable && is_string($e->name)) {
            return !empty($preparedVars[$e->name]);
        }
        return false;
    };

    $exprTouchesUserInput = null;
    $exprTouchesUserInput = static function (?Node $node) use (&$exprTouchesUserInput): bool {
        if ($node === null) {
            return false;
        }
        if ($node instanceof Expr\ArrayDimFetch && $node->var instanceof Expr\Variable && is_string($node->var->name)) {
            if (in_array($node->var->name, SF_SUPERGLOBAL_INPUTS, true)) {
                return true;
            }
        }
        if ($node instanceof Expr\Variable && is_string($node->name) && in_array($node->name, SF_SUPERGLOBAL_INPUTS, true)) {
            return true;
        }
        if ($node instanceof Expr\MethodCall && $node->name instanceof Node\Identifier) {
            $mn = strtolower($node->name->toString());
            if (in_array($mn, ['get_param', 'get_params', 'get_json_params', 'get_body_params', 'get_query_params', 'get_file_params', 'get_body'], true)) {
                return true;
            }
        }
        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node && $exprTouchesUserInput($sub)) {
                return true;
            }
            if (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node && $exprTouchesUserInput($item)) {
                        return true;
                    }
                }
            }
        }
        return false;
    };

    $walkNode = null;
    $walkNode = static function (Node $node, bool $isBareStmtExpr = false) use (
        &$walkNode,
        &$sources,
        &$guards,
        &$sinks,
        &$calls,
        &$flags,
        &$nonceGenerators,
        &$preparedVars,
        &$preparedCallVars,
        &$localClassVars,
        $checkExprIsPrepare,
        $exprTouchesUserInput,
        $symbolId,
        $relFile,
        $idx,
        $ctx
    ): void {
        // Do not descend into nested named function/class declarations, but DO descend into closures &
        // arrow functions: `add_action('hook', function () { ... })` is the most common modern WordPress
        // handler shape and its sinks/sources belong to the enclosing symbol.
        if ($node instanceof Stmt\Function_ || $node instanceof Stmt\Class_) {
            return;
        }

        $line = $node->getStartLine();

        // Track `$sql = $wpdb->prepare(...)`, `$obj = new ClassName(...)`, and invalidate on `$sql .= $raw`
        if ($node instanceof Expr\Assign && $node->var instanceof Expr\Variable && is_string($node->var->name)) {
            $vname = $node->var->name;
            $preparedVars[$vname] = $checkExprIsPrepare($node->expr);
            $preparedCallVars[$vname] = (
                ($node->expr instanceof Expr\MethodCall
                    && $node->expr->name instanceof Node\Identifier
                    && strtolower($node->expr->name->toString()) === 'prepare')
                || ($node->expr instanceof Expr\FuncCall
                    && $node->expr->name instanceof Node\Name
                    && in_array(strtolower($node->expr->name->toString()), ['absint', 'intval'], true))
            );
            if ($node->expr instanceof Expr\New_ && $node->expr->class instanceof Node\Name) {
                $localClassVars[$vname] = sf_resolve_name($node->expr->class, $ctx['ns'], $ctx['use'], $ctx['class']);
            }
        } elseif ($node instanceof Expr\AssignOp\Concat && $node->var instanceof Expr\Variable && is_string($node->var->name)) {
            $vname = $node->var->name;
            if (!empty($preparedCallVars[$vname]) && !$checkExprIsPrepare($node->expr)) {
                $preparedVars[$vname] = false;
                $preparedCallVars[$vname] = false;
                $flags['POST_PREPARE_SQL_CONCAT'] = true;
            }
        }

        // 1. Superglobal sources (`$_GET['id']`, `$_POST`, `$_FILES`, etc.)
        if ($node instanceof Expr\ArrayDimFetch && $node->var instanceof Expr\Variable && is_string($node->var->name)) {
            $sg = $node->var->name;
            if (in_array($sg, SF_SUPERGLOBAL_INPUTS, true)) {
                $paramKey = ($node->dim instanceof Expr) ? (sf_eval_string($node->dim, $idx, $ctx) ?? '*') : '*';
                $sources["\${$sg}[{$paramKey}]"] = [
                    'kind'  => 'superglobal',
                    'source'=> '$' . $sg,
                    'param' => $paramKey,
                    'line'  => $line,
                ];
            } elseif ($sg === '_SERVER' && $node->dim instanceof Expr) {
                $srvKey = sf_eval_string($node->dim, $idx, $ctx) ?? '';
                if (strpos($srvKey, 'HTTP_') === 0 || in_array($srvKey, ['REQUEST_URI', 'QUERY_STRING', 'PATH_INFO', 'PHP_SELF'], true)) {
                    $sources["\$_SERVER[{$srvKey}]"] = [
                        'kind'  => 'server_header',
                        'source'=> '$_SERVER',
                        'param' => $srvKey,
                        'line'  => $line,
                    ];
                }
            }
        }

        // 2. REST WP_REST_Request input methods (`$request->get_param(...)`)
        if ($node instanceof Expr\MethodCall && !($node->name instanceof Node\Identifier)) {
            // `$obj->$method()` / `$this->{$m}()` - runtime dispatch has no static call edge and no static sink,
            // so record it explicitly instead of losing the whole path.
            $flags['DYNAMIC_METHOD_DISPATCH'] = true;
            if ($exprTouchesUserInput($node)) {
                $sinks[] = [
                    'track'        => 'code_exec',
                    'sink'         => 'dynamic_method_call',
                    'direct_input' => true,
                    'line'         => $line,
                ];
            }
        }
        if ($node instanceof Expr\MethodCall && $node->name instanceof Node\Identifier) {
            $mName = $node->name->toString();
            $mLow  = strtolower($mName);

            if (in_array($mLow, ['get_param', 'get_params', 'get_json_params', 'get_body_params', 'get_query_params', 'get_file_params', 'get_body', 'get_header'], true)) {
                $pName = '*';
                if (!empty($node->args) && $node->args[0] instanceof Arg) {
                    $pName = sf_eval_string($node->args[0]->value, $idx, $ctx) ?? '*';
                }
                $sources["rest:{$mLow}[{$pName}]"] = [
                    'kind'  => 'rest_request',
                    'source'=> $mLow,
                    'param' => $pName,
                    'line'  => $line,
                ];
            }

            // `$wpdb` SQL sinks & `$wpdb->prepare` guard
            $isWpdbReceiver = (
                ($node->var instanceof Expr\Variable && $node->var->name === 'wpdb')
                || ($node->var instanceof Expr\PropertyFetch && $node->var->name instanceof Node\Identifier && strtolower($node->var->name->toString()) === 'wpdb')
                || ($node->var instanceof Expr\ArrayDimFetch && $node->var->var instanceof Expr\Variable && $node->var->var->name === 'GLOBALS')
            );

            if ($mLow === 'prepare' && $isWpdbReceiver) {
                $guards[] = [
                    'kind'     => 'sql_prepare',
                    'function' => '$wpdb->prepare',
                    'enforced' => !$isBareStmtExpr,
                    'line'     => $line,
                ];
            }

            if (in_array($mLow, ['query', 'get_results', 'get_row', 'get_var', 'get_col'], true) && $isWpdbReceiver) {
                $arg0 = (!empty($node->args) && $node->args[0] instanceof Arg) ? $node->args[0]->value : null;
                $prepared = $checkExprIsPrepare($arg0);
                $touchesInput = $exprTouchesUserInput($arg0);
                $sinks[] = [
                    'track'       => 'sqli',
                    'sink'        => '$wpdb->' . $mName,
                    'is_prepared' => $prepared,
                    'direct_input'=> $touchesInput,
                    'line'        => $line,
                ];
                if ($prepared && $touchesInput && $mLow !== 'query') {
                    // Prepared user-controlled lookup can still expose unauthorized records (IDOR / CWE-639)
                    $sinks[] = [
                        'track'        => 'data_exposure',
                        'sink'         => '$wpdb->' . $mName . '_read',
                        'direct_input' => true,
                        'line'         => $line,
                    ];
                }
                if (!$prepared) {
                    $flags['RAW_WPDB_QUERY'] = true;
                }
            } elseif (in_array($mLow, ['insert', 'update', 'delete', 'replace'], true) && $isWpdbReceiver) {
                $sinks[] = [
                    'track'        => 'auth_priv_esc',
                    'sink'         => '$wpdb->' . $mName,
                    'direct_input' => $exprTouchesUserInput($node),
                    'line'         => $line,
                ];
            }

            // Role/capability mutation methods on WP_User (`$user->set_role('administrator')`, `$user->add_cap(...)`)
            if (in_array($mLow, ['set_role', 'add_role', 'add_cap'], true)) {
                $arg0 = (!empty($node->args) && $node->args[0] instanceof Arg) ? sf_eval_string($node->args[0]->value, $idx, $ctx) : null;
                $sinks[] = [
                    'track'  => 'auth_priv_esc',
                    'sink'   => 'WP_User::' . $mName,
                    'detail' => $arg0 ?? '<dynamic>',
                    'line'   => $line,
                ];
            } elseif ($mLow === 'extractto') {
                $sinks[] = [
                    'track'        => 'file_ops',
                    'sink'         => 'ZipArchive::extractTo',
                    'direct_input' => $exprTouchesUserInput($node),
                    'line'         => $line,
                ];
            }

            // Outgoing OOP method call edge resolution
            $targetClass = null;
            if ($node->var instanceof Expr\Variable && is_string($node->var->name)) {
                if ($node->var->name === 'this') {
                    $targetClass = $ctx['class'];
                } elseif (isset($localClassVars[$node->var->name])) {
                    $targetClass = $localClassVars[$node->var->name];
                }
            } elseif (
                $node->var instanceof Expr\PropertyFetch
                && $node->var->var instanceof Expr\Variable
                && $node->var->var->name === 'this'
                && $node->var->name instanceof Node\Identifier
                && $ctx['class'] !== null
            ) {
                $propName = $node->var->name->toString();
                $targetClass = $idx->propertyTypes[$ctx['class']][$propName] ?? null;
            } elseif ($node->var instanceof Expr\New_ && $node->var->class instanceof Node\Name) {
                $targetClass = sf_resolve_name($node->var->class, $ctx['ns'], $ctx['use'], $ctx['class']);
            }
            $resolvedSym = sf_resolve_method_symbol($idx, $targetClass, $mName);
            if (isset($idx->knownSymbols[$resolvedSym])) {
                $calls[$resolvedSym] = true;
            }
        }

        // 3. Static method call edges (`self::helper()`, `Helper::validate()`)
        if ($node instanceof Expr\StaticCall && $node->name instanceof Node\Identifier && $node->class instanceof Node\Name) {
            $tClass = sf_resolve_name($node->class, $ctx['ns'], $ctx['use'], $ctx['class']);
            $resolvedSym = sf_resolve_method_symbol($idx, $tClass, $node->name->toString());
            if (isset($idx->knownSymbols[$resolvedSym])) {
                $calls[$resolvedSym] = true;
            }
        }

        // 4. Global / WordPress function calls (Entrypoints, Guards, Sinks, & Plugin Helper Calls)
        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name) {
            $fnRaw = $node->name->toString();
            $fnLow = strtolower(ltrim($fnRaw, '\\'));

            // Record WP-Cron / Action-Scheduler target hooks so their listeners are not treated as inert
            if (
                in_array($fnLow, ['wp_schedule_event', 'wp_schedule_single_event', 'as_schedule_single_action', 'as_schedule_recurring_action', 'wp_next_scheduled'], true)
                && !empty($node->args)
            ) {
                $cronArgIdx = in_array($fnLow, ['as_schedule_single_action', 'as_schedule_recurring_action'], true) ? 1 : 0;
                if (isset($node->args[$cronArgIdx]) && $node->args[$cronArgIdx] instanceof Arg) {
                    $cronHook = sf_eval_string($node->args[$cronArgIdx]->value, $idx, $ctx);
                    if (is_string($cronHook) && $cronHook !== '') {
                        $idx->cronHooks[$cronHook] = $fnLow;
                    }
                }
            }

            // Register entrypoint hooks wherever `add_action` / `add_filter` / `add_shortcode` / `register_rest_route` occur
            sf_try_extract_entrypoint($node, $fnLow, $idx, $ctx);

            // Capability guards (including apply_filters('<hook>', '<default_cap>') extraction)
            if (in_array($fnLow, ['current_user_can', 'user_can', 'current_user_can_for_blog', 'is_super_admin'], true)) {
                $capArgIdx = ($fnLow === 'user_can' || $fnLow === 'current_user_can_for_blog') ? 1 : 0;
                $capVal = null;
                $isFilterOverridable = false;
                if ($fnLow === 'is_super_admin') {
                    $capVal = 'manage_network';
                } elseif (isset($node->args[$capArgIdx]) && $node->args[$capArgIdx] instanceof Arg) {
                    $capExpr = $node->args[$capArgIdx]->value;
                    $capVal = sf_eval_string($capExpr, $idx, $ctx);
                    if (
                        $capVal === null
                        && $capExpr instanceof Expr\FuncCall
                        && $capExpr->name instanceof Node\Name
                        && strtolower(ltrim($capExpr->name->toString(), '\\')) === 'apply_filters'
                        && isset($capExpr->args[1])
                        && $capExpr->args[1] instanceof Arg
                    ) {
                        $capVal = sf_eval_string($capExpr->args[1]->value, $idx, $ctx);
                        $isFilterOverridable = true;
                    }
                }
                $enforced = !$isBareStmtExpr;
                if (!$enforced) {
                    $flags['IGNORED_CAPABILITY_RETURN'] = true;
                }
                if ($isFilterOverridable) {
                    $flags['FILTER_OVERRIDABLE_CAP'] = true;
                }
                $isStrong = ($capVal !== null && in_array($capVal, SF_STRONG_ADMIN_CAPS, true));
                $isPrHigh = ($capVal !== null && in_array($capVal, SF_HIGH_PRIV_PR_H_CAPS, true));
                $guards[] = [
                    'kind'                  => 'capability',
                    'function'              => $fnLow,
                    'capability'            => $capVal ?? '<dynamic>',
                    'is_strong'             => $isStrong,
                    'is_pr_high'            => $isPrHigh,
                    'is_filter_overridable' => $isFilterOverridable,
                    'enforced'              => $enforced,
                    'line'                  => $line,
                ];
            }

            // Weak / misunderstood authorization checks (`is_admin()` trap & `is_user_logged_in()`)
            if ($fnLow === 'is_admin') {
                $guards[] = [
                    'kind'     => 'weak_context_check',
                    'function' => 'is_admin',
                    'enforced' => !$isBareStmtExpr,
                    'line'     => $line,
                ];
            } elseif ($fnLow === 'is_user_logged_in') {
                $guards[] = [
                    'kind'     => 'login_only',
                    'function' => 'is_user_logged_in',
                    'enforced' => !$isBareStmtExpr,
                    'line'     => $line,
                ];
            }

            // Nonce / CSRF checks
            if (in_array($fnLow, ['wp_verify_nonce', 'check_ajax_referer', 'check_admin_referer'], true)) {
                $actIdx = ($fnLow === 'wp_verify_nonce') ? 1 : 0;
                $nonceAct = (isset($node->args[$actIdx]) && $node->args[$actIdx] instanceof Arg)
                    ? (sf_eval_string($node->args[$actIdx]->value, $idx, $ctx) ?? '<dynamic>')
                    : '<default>';

                $enforced = true;
                if ($fnLow === 'wp_verify_nonce' && $isBareStmtExpr) {
                    $enforced = false;
                    $flags['IGNORED_NONCE_RETURN'] = true;
                } elseif ($fnLow === 'check_ajax_referer' && isset($node->args[2]) && $node->args[2] instanceof Arg) {
                    $dieVal = sf_eval_string($node->args[2]->value, $idx, $ctx);
                    if ($dieVal === 'false' && $isBareStmtExpr) {
                        $enforced = false;
                        $flags['AJAX_REFERER_DIE_DISABLED_IGNORED'] = true;
                    }
                }
                $guards[] = [
                    'kind'     => 'nonce',
                    'function' => $fnLow,
                    'action'   => $nonceAct,
                    'enforced' => $enforced,
                    'line'     => $line,
                ];
            }

            // Sanitizers & Escapers
            if (
                strpos($fnLow, 'sanitize_') === 0
                || in_array($fnLow, ['absint', 'intval', 'esc_sql', 'esc_html', 'esc_attr', 'esc_url', 'esc_js', 'wp_kses', 'wp_kses_post', 'realpath', 'wp_check_filetype_and_ext'], true)
            ) {
                $guards[] = [
                    'kind'     => 'sanitizer',
                    'function' => $fnLow,
                    'enforced' => true,
                    'line'     => $line,
                ];
            }

            // `file_get_contents('php://input')` raw body input source
            if ($fnLow === 'file_get_contents' && !empty($node->args) && $node->args[0] instanceof Arg) {
                $p0 = sf_eval_string($node->args[0]->value, $idx, $ctx);
                if ($p0 === 'php://input') {
                    $sources['php://input'] = [
                        'kind'  => 'raw_body',
                        'source'=> 'php://input',
                        'param' => '*',
                        'line'  => $line,
                    ];
                }
            }

            // Track where WordPress nonces are minted (helps detect subscriber/frontend nonce harvesting)
            if (in_array($fnLow, ['wp_create_nonce', 'wp_nonce_field', 'wp_nonce_url'], true)) {
                $nArgIdx = ($fnLow === 'wp_nonce_url') ? 1 : 0;
                $nAct = (isset($node->args[$nArgIdx]) && $node->args[$nArgIdx] instanceof Arg)
                    ? (sf_eval_string($node->args[$nArgIdx]->value, $idx, $ctx) ?? '<dynamic>')
                    : '<default>';
                $nonceGenerators[] = [
                    'function' => $fnLow,
                    'action'   => $nAct,
                    'line'     => $line,
                ];
            }

            // Sensitive WordPress & PHP Sinks
            if (in_array($fnLow, ['update_option', 'add_option', 'delete_option', 'update_site_option', 'delete_site_option'], true)) {
                $optKey = (!empty($node->args) && $node->args[0] instanceof Arg)
                    ? (sf_eval_string($node->args[0]->value, $idx, $ctx) ?? '<dynamic>')
                    : '<unknown>';
                $sinks[] = [
                    'track'        => 'auth_priv_esc',
                    'sink'         => $fnLow,
                    'target_key'   => $optKey,
                    'dynamic_key'  => ($optKey === '<dynamic>'),
                    'line'         => $line,
                ];
                if ($optKey === '<dynamic>') {
                    $flags['ARBITRARY_OPTION_KEY'] = true;
                }
            } elseif (in_array($fnLow, ['wp_insert_user', 'wp_create_user', 'wp_update_user', 'wp_delete_user', 'update_user_meta', 'add_user_meta', 'delete_user_meta', 'wp_set_auth_cookie', 'wp_set_current_user', 'add_role', 'remove_role'], true)) {
                $sinks[] = [
                    'track' => 'auth_priv_esc',
                    'sink'  => $fnLow,
                    'line'  => $line,
                ];
            } elseif (in_array($fnLow, ['move_uploaded_file', 'wp_handle_upload', 'wp_handle_sideload', 'file_put_contents', 'fwrite', 'fopen', 'fputcsv', 'fgetcsv', 'fread', 'fgets', 'fpassthru', 'unlink', 'wp_delete_file', 'rmdir', 'rename', 'copy', 'readfile', 'chmod'], true)) {
                $sinks[] = [
                    'track'        => 'file_ops',
                    'sink'         => $fnLow,
                    'direct_input' => $exprTouchesUserInput($node),
                    'line'         => $line,
                ];
            } elseif ($fnLow === 'file_get_contents') {
                $p0 = (!empty($node->args) && $node->args[0] instanceof Arg) ? sf_eval_string($node->args[0]->value, $idx, $ctx) : null;
                if ($p0 !== 'php://input' && $p0 === null) {
                    $sinks[] = [
                        'track'        => 'file_ops',
                        'sink'         => 'file_get_contents',
                        'direct_input' => $exprTouchesUserInput($node),
                        'line'         => $line,
                    ];
                }
            } elseif (in_array($fnLow, ['unserialize', 'maybe_unserialize'], true)) {
                $sinks[] = [
                    'track'        => 'deserialization',
                    'sink'         => $fnLow,
                    'direct_input' => $exprTouchesUserInput($node),
                    'line'         => $line,
                ];
            } elseif (in_array($fnLow, ['mysqli_query', 'mysql_query', 'pg_query'], true)) {
                $sinks[] = [
                    'track'       => 'sqli',
                    'sink'        => $fnLow,
                    'is_prepared' => false,
                    'line'        => $line,
                ];
            } elseif (in_array($fnLow, ['call_user_func', 'call_user_func_array', 'shell_exec', 'exec', 'system', 'passthru', 'proc_open', 'popen', 'extract', 'simplexml_load_string'], true)) {
                $arg0Static = (!empty($node->args) && $node->args[0] instanceof Arg)
                    ? sf_eval_string($node->args[0]->value, $idx, $ctx)
                    : null;
                if ($arg0Static === null || in_array($fnLow, ['extract', 'simplexml_load_string'], true)) {
                    $sinks[] = [
                        'track'        => 'code_exec',
                        'sink'         => $fnLow,
                        'direct_input' => $exprTouchesUserInput($node),
                        'line'         => $line,
                    ];
                }
            } elseif (in_array($fnLow, ['do_action', 'do_action_ref_array', 'apply_filters', 'apply_filters_ref_array'], true) && !empty($node->args) && $node->args[0] instanceof Arg) {
                $hookArg = sf_eval_string($node->args[0]->value, $idx, $ctx);
                $isAction = (strpos($fnLow, 'do_action') === 0);
                if ($hookArg !== null && $hookArg !== '') {
                    $idx->hookEmitters[] = [
                        'hook'    => $hookArg,
                        'kind'    => $isAction ? 'action' : 'filter',
                        'emitter' => $symbolId,
                        'file'    => $relFile,
                        'line'    => $line,
                    ];
                }
                if ($isAction && ($hookArg === null || $exprTouchesUserInput($node->args[0]->value))) {
                    $sinks[] = [
                        'track'        => 'code_exec',
                        'sink'         => 'dynamic_do_action',
                        'direct_input' => $exprTouchesUserInput($node),
                        'line'         => $line,
                    ];
                }
            } elseif (in_array($fnLow, ['wp_remote_get', 'wp_remote_post', 'wp_remote_head', 'wp_remote_request', 'wp_safe_remote_get', 'curl_exec', 'wp_redirect', 'wp_safe_redirect'], true)) {
                $sinks[] = [
                    'track'        => 'ssrf_or_redirect',
                    'sink'         => $fnLow,
                    'direct_input' => $exprTouchesUserInput($node),
                    'line'         => $line,
                ];
            } elseif (in_array($fnLow, ['wp_delete_post', 'wp_trash_post', 'wp_update_post', 'wp_insert_post', 'update_post_meta', 'delete_post_meta', 'wp_delete_attachment', 'wp_update_term', 'wp_delete_term', 'wp_update_comment', 'wp_delete_comment', 'update_comment_meta'], true)) {
                $sinks[] = [
                    'track' => 'idor_post_mutation',
                    'sink'  => $fnLow,
                    'line'  => $line,
                ];
            } elseif (in_array($fnLow, ['get_post_meta', 'get_user_meta', 'get_users', 'get_userdata', 'get_user_by', 'get_option', 'get_site_option'], true)) {
                if ($exprTouchesUserInput($node) || in_array($fnLow, ['get_users', 'get_userdata', 'get_user_by'], true)) {
                    $sinks[] = [
                        'track'        => 'data_exposure',
                        'sink'         => $fnLow,
                        'direct_input' => $exprTouchesUserInput($node),
                        'line'         => $line,
                    ];
                }
            }

            // Plugin-internal function call edge
            $resolvedFn = sf_resolve_function_symbol($idx, $fnRaw, $ctx['ns']);
            if (isset($idx->knownSymbols[$resolvedFn])) {
                $calls[$resolvedFn] = true;
            }
        }

        // 5. `include` / `require` (LFI / RFI sink when path is non-constant) & `eval`
        if ($node instanceof Expr\Include_) {
            $incPath = sf_eval_string($node->expr, $idx, $ctx);
            // Ignore static `require_once __DIR__ . '/foo.php'` where only magic dir/constants are joined
            $hasDynamicVar = ($incPath === null || strpos($incPath, '{*}') !== false);
            if ($hasDynamicVar && $exprTouchesUserInput($node->expr)) {
                $sinks[] = [
                    'track'        => 'file_ops',
                    'sink'         => 'include_or_require',
                    'direct_input' => true,
                    'line'         => $line,
                ];
            }
        } elseif ($node instanceof Expr\Eval_) {
            $sinks[] = [
                'track'        => 'code_exec',
                'sink'         => 'eval',
                'direct_input' => $exprTouchesUserInput($node->expr),
                'line'         => $line,
            ];
        }

        // 6. Direct `echo` / `print` touching raw superglobal input without esc_*
        if ($node instanceof Stmt\Echo_) {
            foreach ($node->exprs as $echoExpr) {
                if ($exprTouchesUserInput($echoExpr)) {
                    $wrappedEsc = (
                        $echoExpr instanceof Expr\FuncCall
                        && $echoExpr->name instanceof Node\Name
                        && preg_match('/^(?:esc_|wp_kses|absint|intval)/i', ltrim($echoExpr->name->toString(), '\\'))
                    );
                    if (!$wrappedEsc) {
                        $sinks[] = [
                            'track'        => 'xss_echo',
                            'sink'         => 'echo_raw_input',
                            'direct_input' => true,
                            'line'         => $line,
                        ];
                    }
                }
            }
        }

        // Recurse into child nodes, marking root expression of Stmt\Expression as $isBareStmtExpr = true
        if ($node instanceof Stmt\Expression) {
            $walkNode($node->expr, true);
            return;
        }

        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $walkNode($sub, false);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $walkNode($item, false);
                    }
                }
            }
        }
    };

    foreach ($stmts as $s) {
        $walkNode($s, false);
    }

    $idx->symbols[$symbolId] = [
        'id'         => $symbolId,
        'kind'       => $kind,
        'class'      => $ctx['class'],
        'file'       => $relFile,
        'start_line' => $startLine,
        'end_line'   => $endLine,
        'sources'          => array_values($sources),
        'guards'           => $guards,
        'sinks'            => $sinks,
        'calls'            => array_keys($calls),
        'flags'            => array_keys($flags),
        'nonce_generators' => $nonceGenerators,
        'code'             => sf_slice_source($idx, $relFile, $startLine, $endLine),
    ];
}

/**
 * Resolve a WordPress hook/REST/shortcode callback argument expression to a symbol ID.
 * If the callback is an inline Closure/ArrowFunction, indexes its body immediately.
 *
 * @param array<string, mixed> $ctx
 */
function sf_resolve_wp_callback(?Expr $cbExpr, SF_PluginIndex $idx, array $ctx): ?string {
    if ($cbExpr === null) {
        return null;
    }

    // Inline Closure or ArrowFunction
    if ($cbExpr instanceof Expr\Closure || $cbExpr instanceof Expr\ArrowFunction) {
        $sLine = $cbExpr->getStartLine();
        $eLine = $cbExpr->getEndLine();
        $synId = sprintf('Closure@%s:L%d-%d', $ctx['file'], $sLine, $eLine);
        $idx->knownSymbols[$synId] = true;
        if (!isset($idx->symbols[$synId])) {
            $bodyStmts = ($cbExpr instanceof Expr\Closure)
                ? ($cbExpr->stmts ?? [])
                : [new Stmt\Return_($cbExpr->expr, $cbExpr->getAttributes())];
            sf_analyze_callable_body($synId, 'closure', $ctx['file'], $sLine, $eLine, $bodyStmts, $idx, $ctx);
        }
        return $synId;
    }

    // String callback: 'my_function', '__return_true', or 'MyClass::handle'
    $strVal = sf_eval_string($cbExpr, $idx, $ctx);
    if ($strVal !== null && $strVal !== '') {
        $clean = ltrim($strVal, '\\');
        if (strpos($clean, '::') !== false) {
            [$clsPart, $mPart] = explode('::', $clean, 2);
            $fqCls = $ctx['use'][strtolower($clsPart)] ?? ($ctx['ns'] !== '' && !isset($idx->shortClassMap[strtolower($clsPart)]) ? $ctx['ns'] . '\\' . $clsPart : $clsPart);
            return sf_resolve_method_symbol($idx, $fqCls, $mPart);
        }
        return sf_resolve_function_symbol($idx, $clean, $ctx['ns']);
    }

    // Array callback: [$this, 'handle'], [self::class, 'handle'], [Controller::class, 'handle'], [$this->ctrl, 'handle']
    if ($cbExpr instanceof Expr\Array_ && count($cbExpr->items) >= 2) {
        $item0 = $cbExpr->items[0];
        $item1 = $cbExpr->items[1];
        if ($item0 === null || $item1 === null) {
            return null;
        }
        $methodName = sf_eval_string($item1->value, $idx, $ctx);
        if ($methodName === null || $methodName === '') {
            return null;
        }
        $objExpr = $item0->value;
        $targetClass = null;

        if ($objExpr instanceof Expr\Variable && $objExpr->name === 'this') {
            $targetClass = $ctx['class'];
        } elseif (
            $objExpr instanceof Expr\PropertyFetch
            && $objExpr->var instanceof Expr\Variable
            && $objExpr->var->name === 'this'
            && $objExpr->name instanceof Node\Identifier
            && $ctx['class'] !== null
        ) {
            $pName = $objExpr->name->toString();
            $targetClass = $idx->propertyTypes[$ctx['class']][$pName] ?? null;
        } elseif ($objExpr instanceof Expr\New_ && $objExpr->class instanceof Node\Name) {
            $targetClass = sf_resolve_name($objExpr->class, $ctx['ns'], $ctx['use'], $ctx['class']);
        } else {
            $clsStr = sf_eval_string($objExpr, $idx, $ctx);
            if ($clsStr !== null && $clsStr !== '') {
                $cleanCls = ltrim($clsStr, '\\');
                $targetClass = $ctx['use'][strtolower($cleanCls)] ?? $cleanCls;
            }
        }
        return sf_resolve_method_symbol($idx, $targetClass, $methodName);
    }

    return null;
}

/**
 * Extract `add_action`, `add_filter`, `add_shortcode`, and `register_rest_route` calls.
 *
 * @param array<string, mixed> $ctx
 */
function sf_try_extract_entrypoint(Expr\FuncCall $call, string $fnLow, SF_PluginIndex $idx, array $ctx): void {
    $line = $call->getStartLine();

    if (in_array($fnLow, ['add_action', 'add_filter'], true) && count($call->args) >= 2) {
        if (!($call->args[0] instanceof Arg) || !($call->args[1] instanceof Arg)) {
            return;
        }
        $hook = sf_eval_string($call->args[0]->value, $idx, $ctx);
        if ($hook === null || $hook === '') {
            $hook = '<dynamic_hook>';
        }

        $cbSymAny = sf_resolve_wp_callback($call->args[1]->value, $idx, $ctx);
        if ($cbSymAny !== null) {
            $idx->hookListeners[] = [
                'hook'     => $hook,
                'kind'     => ($fnLow === 'add_filter') ? 'filter' : 'action',
                'callback' => $cbSymAny,
                'file'     => $ctx['file'],
                'line'     => $line,
            ];
        }

        $epKind = null;
        $auth   = 'authenticated';
        $actionName = $hook;

        if (strpos($hook, 'wp_ajax_nopriv_') === 0) {
            $epKind = 'wp_ajax_nopriv';
            $auth   = 'unauthenticated';
            $actionName = substr($hook, strlen('wp_ajax_nopriv_'));
        } elseif (strpos($hook, 'wp_ajax_') === 0) {
            $epKind = 'wp_ajax';
            $auth   = 'authenticated';
            $actionName = substr($hook, strlen('wp_ajax_'));
        } elseif (strpos($hook, 'wc_ajax_') === 0) {
            $epKind = 'wp_ajax_nopriv';
            $auth   = 'unauthenticated';
            $actionName = substr($hook, strlen('wc_ajax_'));
        } elseif (strpos($hook, 'woocommerce_api_') === 0) {
            $epKind = 'wp_ajax_nopriv';
            $auth   = 'unauthenticated';
            $actionName = substr($hook, strlen('woocommerce_api_'));
        } elseif (strpos($hook, 'admin_post_nopriv_') === 0) {
            $epKind = 'admin_post_nopriv';
            $auth   = 'unauthenticated';
            $actionName = substr($hook, strlen('admin_post_nopriv_'));
        } elseif (strpos($hook, 'admin_post_') === 0) {
            $epKind = 'admin_post';
            $auth   = 'authenticated';
            $actionName = substr($hook, strlen('admin_post_'));
        } elseif (in_array($hook, ['init', 'wp_loaded', 'template_redirect', 'parse_request', 'wp'], true)) {
            $epKind = 'wp_lifecycle_public';
            $auth   = 'unauthenticated';
        } elseif (in_array($hook, ['admin_init', 'admin_menu', 'wp_dashboard_setup'], true) || strpos($hook, 'load-') === 0) {
            $epKind = 'wp_lifecycle_admin';
            $auth   = 'authenticated';
        }

        if ($epKind === null) {
            // Unmapped hook: WP-Cron target, webhook, 3rd-party lifecycle (`save_post`, `authenticate`,
            // `registration_errors`, WooCommerce, ACF, ...). Keep it in the audit surface instead of
            // silently discarding it - these are classic unauthenticated/second-order bug carriers.
            $epKind = ($hook === '<dynamic_hook>') ? 'dynamic_hook' : 'custom_hook';
            $auth   = 'unknown';
        }

        $cbSym = sf_resolve_wp_callback($call->args[1]->value, $idx, $ctx);
        if ($cbSym === null) {
            // Filter-injected or runtime-resolved callback: record the surface with no resolved symbol so the
            // analyzer can keep it as an unresolved lead instead of losing the hook entirely.
            $idx->entrypoints[] = [
                'kind'                => $epKind,
                'hook_or_route'       => $hook,
                'action_name'         => $actionName,
                'http_methods'        => ['GET', 'POST'],
                'default_auth'        => $auth,
                'callback'            => null,
                'permission_callback' => null,
                'registered_file'     => $ctx['file'],
                'registered_line'     => $line,
                'resolution'          => 'unresolved_callback',
                'reachability'        => ($epKind === 'custom_hook' || $epKind === 'dynamic_hook') ? 'async_or_third_party' : 'request',
            ];
            return;
        }

        $idx->entrypoints[] = [
            'kind'                => $epKind,
            'hook_or_route'       => $hook,
            'action_name'         => $actionName,
            'http_methods'        => ['GET', 'POST'],
            'default_auth'        => $auth,
            'callback'            => $cbSym,
            'permission_callback' => null,
            'registered_file'     => $ctx['file'],
            'registered_line'     => $line,
            'reachability'        => ($epKind === 'custom_hook' || $epKind === 'dynamic_hook') ? 'async_or_third_party' : 'request',
        ];
        return;
    }

    if (in_array($fnLow, ['add_menu_page', 'add_submenu_page', 'add_options_page', 'add_management_page', 'add_users_page', 'add_theme_page'], true)) {
        $isSub = ($fnLow === 'add_submenu_page');
        $capIdx = $isSub ? 3 : 2;
        $slugIdx = $isSub ? 4 : 3;
        $cbIdx = $isSub ? 5 : 4;
        $capStr = (isset($call->args[$capIdx]) && $call->args[$capIdx] instanceof Arg) ? (sf_eval_string($call->args[$capIdx]->value, $idx, $ctx) ?? '<dynamic>') : '?';
        $slugStr = (isset($call->args[$slugIdx]) && $call->args[$slugIdx] instanceof Arg) ? (sf_eval_string($call->args[$slugIdx]->value, $idx, $ctx) ?? '?') : '?';
        $cbPage = (isset($call->args[$cbIdx]) && $call->args[$cbIdx] instanceof Arg) ? sf_resolve_wp_callback($call->args[$cbIdx]->value, $idx, $ctx) : null;
        $idx->adminPages[] = [
            'function'   => $fnLow,
            'menu_slug'  => $slugStr,
            'capability' => $capStr,
            'callback'   => $cbPage,
            'file'       => $ctx['file'],
            'line'       => $line,
        ];
        if ($cbPage !== null) {
            // Menu-page render callbacks carry the page's declared capability as their only guard.
            $idx->entrypoints[] = [
                'kind'                => 'admin_page',
                'hook_or_route'       => 'admin.php?page=' . $slugStr,
                'action_name'         => $slugStr,
                'http_methods'        => ['GET', 'POST'],
                'default_auth'        => in_array($capStr, ['read', 'exist', 'level_0'], true) ? 'authenticated' : 'custom_permission_callback',
                'callback'            => $cbPage,
                'permission_callback' => $capStr,
                'registered_file'     => $ctx['file'],
                'registered_line'     => $line,
                'reachability'        => 'request',
            ];
        }
        return;
    }

    if ($fnLow === 'add_shortcode' && count($call->args) >= 2) {
        if (!($call->args[0] instanceof Arg) || !($call->args[1] instanceof Arg)) {
            return;
        }
        $tag = sf_eval_string($call->args[0]->value, $idx, $ctx) ?? '<dynamic>';
        $cbSym = sf_resolve_wp_callback($call->args[1]->value, $idx, $ctx);
        if ($cbSym === null) {
            return;
        }
        $idx->entrypoints[] = [
            'kind'                => 'shortcode',
            'hook_or_route'       => '[' . $tag . ']',
            'action_name'         => $tag,
            'http_methods'        => ['POST', 'GET'],
            'default_auth'        => 'contributor_or_public',
            'callback'            => $cbSym,
            'permission_callback' => null,
            'registered_file'     => $ctx['file'],
            'registered_line'     => $line,
        ];
        return;
    }

    if ($fnLow === 'register_block_type' && count($call->args) >= 2 && $call->args[1] instanceof Arg) {
        $blkExpr = $call->args[1]->value;
        if (!($blkExpr instanceof Expr\Array_)) {
            $blkName = ($call->args[0] instanceof Arg) ? (sf_eval_string($call->args[0]->value, $idx, $ctx) ?? 'dynamic/block') : 'dynamic/block';
            $idx->entrypoints[] = [
                'kind'                => 'gutenberg_block_dynamic',
                'hook_or_route'       => 'block:' . $blkName,
                'action_name'         => $blkName,
                'http_methods'        => ['POST', 'GET'],
                'default_auth'        => 'unknown',
                'callback'            => null,
                'permission_callback' => '<unknown>',
                'registered_file'     => $ctx['file'],
                'registered_line'     => $line,
                'resolution'          => 'dynamic_block_config',
                'reachability'        => 'request',
            ];
            return;
        }
        if ($blkExpr instanceof Expr\Array_) {
            $blkName = ($call->args[0] instanceof Arg) ? (sf_eval_string($call->args[0]->value, $idx, $ctx) ?? 'dynamic/block') : 'dynamic/block';
            foreach ($blkExpr->items as $kv) {
                if ($kv !== null && $kv->key !== null && sf_eval_string($kv->key, $idx, $ctx) === 'render_callback') {
                    $cbSym = sf_resolve_wp_callback($kv->value, $idx, $ctx);
                    if ($cbSym !== null) {
                        $idx->entrypoints[] = [
                            'kind'                => 'gutenberg_block',
                            'hook_or_route'       => 'block:' . $blkName,
                            'action_name'         => $blkName,
                            'http_methods'        => ['POST', 'GET'],
                            'default_auth'        => 'contributor_or_public',
                            'callback'            => $cbSym,
                            'permission_callback' => null,
                            'registered_file'     => $ctx['file'],
                            'registered_line'     => $line,
                        ];
                    }
                    break;
                }
            }
        }
        return;
    }

    if ($fnLow === 'register_rest_route' && count($call->args) >= 3) {
        if (!($call->args[0] instanceof Arg) || !($call->args[1] instanceof Arg) || !($call->args[2] instanceof Arg)) {
            return;
        }
        $nsStr    = trim(sf_eval_string($call->args[0]->value, $idx, $ctx) ?? '{ns}', '/');
        $routeStr = '/' . ltrim(sf_eval_string($call->args[1]->value, $idx, $ctx) ?? '{route}', '/');
        $fullRoute = '/wp-json/' . $nsStr . $routeStr;

        $argsExpr = $call->args[2]->value;
        $routeSpecs = [];
        if ($argsExpr instanceof Expr\Array_) {
            $hasStringKeys = false;
            foreach ($argsExpr->items as $it) {
                if ($it !== null && $it->key !== null && sf_eval_string($it->key, $idx, $ctx) !== null) {
                    $ak = sf_eval_string($it->key, $idx, $ctx);
                    if (!ctype_digit((string) $ak)) {
                        $hasStringKeys = true;
                        break;
                    }
                }
            }
            if ($hasStringKeys) {
                $routeSpecs[] = $argsExpr;
            } else {
                foreach ($argsExpr->items as $it) {
                    if ($it !== null && $it->value instanceof Expr\Array_) {
                        $routeSpecs[] = $it->value;
                    }
                }
            }
        }

        if (empty($routeSpecs)) {
            // Route table built in a variable / returned by a helper: the surface exists but cannot be
            // resolved statically. Record it as a dynamic route instead of dropping the whole registration.
            $idx->entrypoints[] = [
                'kind'                => 'rest_route_dynamic',
                'hook_or_route'       => $fullRoute,
                'action_name'         => $fullRoute,
                'http_methods'        => ['GET', 'POST'],
                'default_auth'        => 'unknown',
                'callback'            => null,
                'permission_callback' => '<unknown>',
                'registered_file'     => $ctx['file'],
                'registered_line'     => $line,
                'resolution'          => 'dynamic_route_table',
                'reachability'        => 'request',
            ];
        }

        foreach ($routeSpecs as $specArr) {
            $cbExpr   = null;
            $permExpr = null;
            $methods  = 'GET';

            foreach ($specArr->items as $kv) {
                if ($kv === null || $kv->key === null) {
                    continue;
                }
                $kName = sf_eval_string($kv->key, $idx, $ctx);
                if ($kName === 'callback') {
                    $cbExpr = $kv->value;
                } elseif ($kName === 'permission_callback') {
                    $permExpr = $kv->value;
                } elseif ($kName === 'methods') {
                    $mVal = sf_eval_string($kv->value, $idx, $ctx);
                    if ($mVal !== null) {
                        $methods = $mVal;
                    } elseif ($kv->value instanceof Expr\ClassConstFetch && $kv->value->name instanceof Node\Identifier) {
                        $methods = $kv->value->name->toString();
                    }
                }
            }

            $cbSym = sf_resolve_wp_callback($cbExpr, $idx, $ctx);
            if ($cbSym === null) {
                continue;
            }

            $permSym = ($permExpr !== null) ? (sf_resolve_wp_callback($permExpr, $idx, $ctx) ?? '<dynamic_perm>') : '<missing_permission_callback>';
            $defaultAuth = 'custom_permission_callback';
            if (in_array($permSym, ['__return_true', '<missing_permission_callback>'], true)) {
                $defaultAuth = 'unauthenticated';
            } elseif ($permSym === 'is_user_logged_in') {
                $defaultAuth = 'authenticated';
            }

            $idx->entrypoints[] = [
                'kind'                => 'rest_route',
                'hook_or_route'       => $fullRoute,
                'action_name'         => $fullRoute,
                'http_methods'        => [strtoupper($methods)],
                'default_auth'        => $defaultAuth,
                'callback'            => $cbSym,
                'permission_callback' => $permSym,
                'registered_file'     => $ctx['file'],
                'registered_line'     => $line,
            ];
        }
    }
}

function sf_stmt_is_abspath_guard(Stmt $stmt, SF_PluginIndex $idx, string $relFile): bool {
    if ($stmt instanceof Stmt\If_) {
        $condCode = sf_slice_source($idx, $relFile, $stmt->cond->getStartLine(), $stmt->cond->getEndLine(), 3);
        return (stripos($condCode, 'ABSPATH') !== false || stripos($condCode, 'WPINC') !== false);
    }
    if ($stmt instanceof Stmt\Expression) {
        $e = $stmt->expr;
        if (
            $e instanceof Expr\BinaryOp\BooleanOr
            || $e instanceof Expr\BinaryOp\LogicalOr
            || $e instanceof Expr\Ternary
        ) {
            $exprCode = sf_slice_source($idx, $relFile, $stmt->getStartLine(), $stmt->getEndLine(), 3);
            if (
                (stripos($exprCode, 'ABSPATH') !== false || stripos($exprCode, 'WPINC') !== false)
                && preg_match('/\b(?:exit|die)\b/i', $exprCode)
            ) {
                return true;
            }
        }
    }
    return false;
}

/**
 * Walk file AST in Pass 2 to analyze all functions, class methods, and top-level/block executable statements.
 *
 * @param Node[]               $stmts
 * @param array<string, mixed> $ctx
 */
function sf_pass2_walk(array $stmts, SF_PluginIndex $idx, array $ctx, bool $isFileRoot = false, string $scopeSuffix = ''): void {
    $topLevelExecutable = [];
    $hasAbspathGuard = !empty($ctx['has_abspath_guard']);

    foreach ($stmts as $sIdx => $stmt) {
        if (sf_stmt_is_abspath_guard($stmt, $idx, $ctx['file'])) {
            $hasAbspathGuard = true;
            $ctx['has_abspath_guard'] = true;
            continue;
        }
        if ($stmt instanceof Stmt\Namespace_) {
            $subCtx = $ctx;
            $subCtx['ns'] = $stmt->name ? $stmt->name->toString() : '';
            $subCtx['use'] = [];
            $subCtx['has_abspath_guard'] = $hasAbspathGuard;
            sf_pass2_walk($stmt->stmts, $idx, $subCtx, $isFileRoot, $scopeSuffix . ':ns' . $sIdx);
            continue;
        }
        if ($stmt instanceof Stmt\Use_ && $stmt->type === Stmt\Use_::TYPE_NORMAL) {
            foreach ($stmt->uses as $u) {
                $ctx['use'][strtolower($u->getAlias()->toString())] = ltrim($u->name->toString(), '\\');
            }
            continue;
        }
        if ($stmt instanceof Stmt\GroupUse) {
            $prefix = ltrim($stmt->prefix->toString(), '\\');
            foreach ($stmt->uses as $u) {
                if ($stmt->type === Stmt\Use_::TYPE_NORMAL || $u->type === Stmt\Use_::TYPE_NORMAL) {
                    $ctx['use'][strtolower($u->getAlias()->toString())] = $prefix . '\\' . ltrim($u->name->toString(), '\\');
                }
            }
            continue;
        }
        if ($stmt instanceof Stmt\Function_) {
            $fnShort = $stmt->name->toString();
            $fnFq = $ctx['ns'] !== '' ? ($ctx['ns'] . '\\' . $fnShort) : $fnShort;
            sf_analyze_callable_body(
                $fnFq,
                'function',
                $ctx['file'],
                $stmt->getStartLine(),
                $stmt->getEndLine(),
                $stmt->stmts ?? [],
                $idx,
                $ctx
            );
            continue;
        }
        if ($stmt instanceof Stmt\Class_ || $stmt instanceof Stmt\Trait_) {
            if ($stmt->name === null) {
                continue;
            }
            $short = $stmt->name->toString();
            $fqcn = $ctx['ns'] !== '' ? ($ctx['ns'] . '\\' . $short) : $short;
            $clsCtx = $ctx;
            $clsCtx['class'] = $fqcn;

            foreach ($stmt->stmts as $member) {
                if ($member instanceof Stmt\ClassMethod) {
                    $mName = $member->name->toString();
                    sf_analyze_callable_body(
                        $fqcn . '::' . $mName,
                        'method',
                        $ctx['file'],
                        $member->getStartLine(),
                        $member->getEndLine(),
                        $member->stmts ?? [],
                        $idx,
                        $clsCtx
                    );
                }
            }
            continue;
        }

        // Unwrap `if (!class_exists(...))` / `if (!function_exists(...))` blocks that mix declarations & hook registrations
        if ($stmt instanceof Stmt\If_) {
            $containsDecl = false;
            foreach ($stmt->stmts as $inner) {
                if ($inner instanceof Stmt\Class_ || $inner instanceof Stmt\Function_ || $inner instanceof Stmt\Trait_) {
                    $containsDecl = true;
                    break;
                }
            }
            if ($containsDecl) {
                $subCtx = $ctx;
                $subCtx['has_abspath_guard'] = $hasAbspathGuard;
                sf_pass2_walk($stmt->stmts, $idx, $subCtx, false, $scopeSuffix . ':if' . $sIdx);
                continue;
            }
        }

        if (!($stmt instanceof Stmt\Declare_ || $stmt instanceof Stmt\Nop || $stmt instanceof Stmt\Const_)) {
            $topLevelExecutable[] = $stmt;
        }
    }

    if (!empty($topLevelExecutable)) {
        $topId = '__top__' . $scopeSuffix . '@' . $ctx['file'];
        $sLine = $topLevelExecutable[0]->getStartLine();
        $eLine = $topLevelExecutable[count($topLevelExecutable) - 1]->getEndLine();
        sf_analyze_callable_body($topId, 'file_top_level', $ctx['file'], $sLine, $eLine, $topLevelExecutable, $idx, $ctx);

        $topRec = $idx->symbols[$topId] ?? null;
        // `uninstall.php` is only ever executed by WordPress during an administrator-initiated uninstall
        // (WP_UNINSTALL_PLUGIN), so it is not remotely reachable and must not be reported as an
        // unauthenticated entrypoint.
        $isUninstallScript = (strtolower(basename((string) $ctx['file'])) === 'uninstall.php');
        if (
            $isFileRoot
            && !$hasAbspathGuard
            && !$isUninstallScript
            && is_array($topRec)
            && (!empty($topRec['sinks']) || !empty($topRec['sources']))
        ) {
            $idx->entrypoints[] = [
                'kind'                => 'direct_php_file',
                'hook_or_route'       => $ctx['file'],
                'action_name'         => $ctx['file'],
                'http_methods'        => ['GET', 'POST'],
                'default_auth'        => 'unauthenticated',
                'callback'            => $topId,
                'permission_callback' => null,
                'registered_file'     => $ctx['file'],
                'registered_line'     => $sLine,
                'reachability'        => 'request',
            ];
        } elseif (is_array($topRec) && empty($topRec['sinks']) && empty($topRec['sources'])) {
            unset($idx->symbols[$topId]);
        }
    }
}

foreach ($index->parsedFiles as $relPath => $parsedMeta) {
    sf_pass2_walk($parsedMeta['stmts'], $index, [
        'file' => $relPath,
        'ns' => '',
        'use' => [],
        'class' => null,
    ], true);
}

// Reclassify listeners of WP-Cron / Action-Scheduler target hooks (`cronHooks` is only complete after every
// file has been walked, so this runs as an order-independent post-pass).
if (!empty($index->cronHooks)) {
    foreach ($index->entrypoints as $epIdx => $ep) {
        $epHook = (string) ($ep['hook_or_route'] ?? '');
        if (($ep['kind'] ?? '') !== 'custom_hook' || !isset($index->cronHooks[$epHook])) {
            continue;
        }
        $index->entrypoints[$epIdx]['kind'] = 'cron_hook';
        $index->entrypoints[$epIdx]['default_auth'] = 'unauthenticated';
        $index->entrypoints[$epIdx]['reachability'] = 'cron';
        $index->entrypoints[$epIdx]['scheduled_by'] = $index->cronHooks[$epHook];
    }
}

// Assemble cross-file Hook & Filter Trust Graph (`do_action`/`apply_filters` -> `add_action`/`add_filter`)
$hookGraph = [];
foreach ($index->hookEmitters as $em) {
    $h = $em['hook'];
    if (!isset($hookGraph[$h])) {
        $hookGraph[$h] = ['kind' => $em['kind'], 'emitters' => [], 'listeners' => []];
    }
    $hookGraph[$h]['emitters'][] = $em;
}
foreach ($index->hookListeners as $ls) {
    $h = $ls['hook'];
    if (!isset($hookGraph[$h])) {
        $hookGraph[$h] = ['kind' => $ls['kind'], 'emitters' => [], 'listeners' => []];
    }
    $hookGraph[$h]['listeners'][] = $ls;
}

$output = [
    'ok'                 => true,
    'plugin_root_name'   => basename($pluginRoot),
    'php_files_scanned'  => count($phpFiles),
    'php_files_parsed'   => count($index->parsedFiles),
    'parse_error_count'  => count($index->parseErrors),
    'parse_errors'       => array_slice($index->parseErrors, 0, 50),
    'symbol_count'       => count($index->symbols),
    'entrypoint_count'   => count($index->entrypoints),
    'entrypoints'        => $index->entrypoints,
    'hook_graph'         => $hookGraph,
    'admin_pages'        => $index->adminPages,
    'cron_hooks'         => $index->cronHooks,
    'symbols'            => $index->symbols,
];

echo json_encode($output, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
