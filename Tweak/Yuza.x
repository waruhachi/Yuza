#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

#pragma mark - Utilities

static inline BOOL isBoolNumber(id obj) {
	if (![obj isKindOfClass:NSNumber.class]) return NO;
	return CFGetTypeID((__bridge CFTypeRef)obj) == CFBooleanGetTypeID();
}

static inline NSString *suiteKeyFromName(NSString *suite) {
	return suite.length ? [@"suite:" stringByAppendingString:suite] : @"standard";
}

static NSString *prettyType(id v) {
	if (!v) return @"nil";
	if ([v isKindOfClass:NSString.class]) return @"String";
	if ([v isKindOfClass:NSNumber.class]) return isBoolNumber(v) ? @"Bool" : @"Number";
	if ([v isKindOfClass:NSArray.class]) return @"Array";
	if ([v isKindOfClass:NSDictionary.class]) return @"Dictionary";
	if ([v isKindOfClass:NSData.class]) return @"Data";
	if ([v isKindOfClass:NSDate.class]) return @"Date";
	if ([v isKindOfClass:NSURL.class]) return @"URL";
	return NSStringFromClass([v class]);
}

static NSString *dataToBase64(NSData *d) {
	return [d base64EncodedStringWithOptions:0] ?: @"";
}

static NSData *base64ToData(NSString *s) {
	return [[NSData alloc] initWithBase64EncodedString:s options:0];
}

static NSString *jsonPrettyString(id obj) {
	if (!obj) return @"";
	if (![NSJSONSerialization isValidJSONObject:obj]) return @"";
	NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:NSJSONWritingPrettyPrinted error:nil];
	return data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
}

static id parseJSONOrPlist(NSString *text) {
	if (!text.length) return nil;
	NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];

	id json = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:nil];
	if (json && ([json isKindOfClass:NSArray.class] || [json isKindOfClass:NSDictionary.class])) return json;

	id plist = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListMutableContainers format:nil error:nil];
	if (plist && ([plist isKindOfClass:NSArray.class] || [plist isKindOfClass:NSDictionary.class])) return plist;

	return nil;
}

#pragma mark - Swizzle helper

static void SwizzleInstanceMethod(Class cls, SEL original, SEL replacement) {
	Method m1 = class_getInstanceMethod(cls, original);
	Method m2 = class_getInstanceMethod(cls, replacement);
	if (!m1 || !m2) return;

	BOOL added = class_addMethod(cls, original,
		method_getImplementation(m2),
		method_getTypeEncoding(m2));
	if (added) {
		class_replaceMethod(cls, replacement,
			method_getImplementation(m1),
			method_getTypeEncoding(m1));
	} else {
		method_exchangeImplementations(m1, m2);
	}
}

#pragma mark - Tracking suites/instances

static const void *kSuiteNameAssocKey = &kSuiteNameAssocKey;
static dispatch_queue_t trackedQueue;
static NSHashTable<NSUserDefaults *> *trackedDefaults;	// weak

static inline NSString *getSuiteName(NSUserDefaults *ud) {
	return objc_getAssociatedObject(ud, kSuiteNameAssocKey);
}
static inline void setSuiteName(NSUserDefaults *ud, NSString *suite) {
	objc_setAssociatedObject(ud, kSuiteNameAssocKey, suite, OBJC_ASSOCIATION_COPY_NONATOMIC);
}

static void trackDefaults(NSUserDefaults *ud) {
	if (!ud) return;
	dispatch_async(trackedQueue, ^{
		if (!trackedDefaults) trackedDefaults = [NSHashTable weakObjectsHashTable];
		[trackedDefaults addObject:ud];
	});
}

static NSArray<NSUserDefaults *> *allTrackedDefaults(void) {
	__block NSArray *arr = nil;
	dispatch_sync(trackedQueue, ^{
		arr = trackedDefaults.allObjects ?: @[];
	});
	return arr;
}

#pragma mark - Override store

@interface DefaultsOverrideStore : NSObject
+ (instancetype)shared;

- (id)overrideForSuite:(NSString *)suite key:(NSString *)key;
- (BOOL)hasOverrideForSuite:(NSString *)suite key:(NSString *)key;
- (NSDictionary *)allOverridesForSuite:(NSString *)suite;

- (void)setOverride:(id)value suite:(NSString *)suite key:(NSString *)key;	// synchronous
- (void)removeOverrideForSuite:(NSString *)suite key:(NSString *)key;

@end

@implementation DefaultsOverrideStore {
	NSMutableDictionary *_cache;  // suiteKey -> { key:value }
	dispatch_queue_t _q;
}

+ (instancetype)shared {
	static DefaultsOverrideStore *s;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		s = [DefaultsOverrideStore new];
	});
	return s;
}

static NSString *const kService = @"com.defaults.override.store";
static NSString *const kAccount = @"overrides_blob";

+ (NSDictionary *)loadBlob {
	NSDictionary *query = @{
		(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
		(__bridge id)kSecAttrService: kService,
		(__bridge id)kSecAttrAccount: kAccount,
		(__bridge id)kSecReturnData: @YES,
		(__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
	};

	CFTypeRef outData = NULL;
	OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &outData);
	if (status != errSecSuccess || !outData) return nil;

	NSData *data = (__bridge_transfer NSData *)outData;
	if (!data.length) return nil;

	id obj = [NSPropertyListSerialization propertyListWithData:data
													   options:NSPropertyListMutableContainers
														format:nil
														 error:nil];
	return [obj isKindOfClass:NSDictionary.class] ? obj : nil;
}

+ (void)saveBlob:(NSDictionary *)dict {
	NSData *data = [NSPropertyListSerialization dataWithPropertyList:dict
															  format:NSPropertyListBinaryFormat_v1_0
															 options:0
															   error:nil];
	if (!data) return;

	NSDictionary *query = @{
		(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
		(__bridge id)kSecAttrService: kService,
		(__bridge id)kSecAttrAccount: kAccount
	};

	NSDictionary *attrs = @{(__bridge id)kSecValueData: data};

	OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)attrs);
	if (status == errSecItemNotFound) {
		NSMutableDictionary *add = [query mutableCopy];
		add[(__bridge id)kSecValueData] = data;
		// ensure available early after reboot/unlock
		add[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlock;
		SecItemAdd((__bridge CFDictionaryRef)add, NULL);
	}
}

- (instancetype)init {
	if ((self = [super init])) {
		_q = dispatch_queue_create("com.defaults.override.store.queue", DISPATCH_QUEUE_SERIAL);
		_cache = [[[self.class loadBlob] mutableCopy] ?: @{} mutableCopy];
	}
	return self;
}

- (id)overrideForSuite:(NSString *)suite key:(NSString *)key {
	if (!key.length) return nil;
	__block id out = nil;
	dispatch_sync(_q, ^{
		NSDictionary *suiteDict = _cache[suiteKeyFromName(suite)];
		out = suiteDict[key];
	});
	return out;
}

- (BOOL)hasOverrideForSuite:(NSString *)suite key:(NSString *)key {
	return [self overrideForSuite:suite key:key] != nil;
}

- (NSDictionary *)allOverridesForSuite:(NSString *)suite {
	__block NSDictionary *out = nil;
	dispatch_sync(_q, ^{
		out = [_cache[suiteKeyFromName(suite)] copy] ?: @{};
	});
	return out;
}

// synchronous write to prevent losing changes when app terminates quickly
- (void)setOverride:(id)value suite:(NSString *)suite key:(NSString *)key {
	if (!key.length) return;
	dispatch_sync(_q, ^{
		NSString *sk = suiteKeyFromName(suite);
		NSMutableDictionary *suiteDict = [_cache[sk] mutableCopy] ?: [NSMutableDictionary new];

		if (value) suiteDict[key] = value;
		else
			[suiteDict removeObjectForKey:key];

		_cache[sk] = suiteDict;
		[self.class saveBlob:_cache];
	});
}

- (void)removeOverrideForSuite:(NSString *)suite key:(NSString *)key {
	[self setOverride:nil suite:suite key:key];
}

@end

#pragma mark - NSUserDefaults hooks via swizzling

@interface NSUserDefaults (OverrideHooks)
@end

@implementation NSUserDefaults (OverrideHooks)

+ (void)load {
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		trackedQueue = dispatch_queue_create("com.defaults.tracked.queue", DISPATCH_QUEUE_SERIAL);
		trackDefaults(NSUserDefaults.standardUserDefaults);

		SwizzleInstanceMethod(self, @selector(initWithSuiteName:), @selector(_yazu_initWithSuiteName:));

		SwizzleInstanceMethod(self, @selector(objectForKey:), @selector(_yazu_objectForKey:));
		SwizzleInstanceMethod(self, @selector(objectForKeyedSubscript:), @selector(_yazu_objectForKeyedSubscript:));

		SwizzleInstanceMethod(self, @selector(boolForKey:), @selector(_yazu_boolForKey:));
		SwizzleInstanceMethod(self, @selector(integerForKey:), @selector(_yazu_integerForKey:));
		SwizzleInstanceMethod(self, @selector(doubleForKey:), @selector(_yazu_doubleForKey:));
		SwizzleInstanceMethod(self, @selector(floatForKey:), @selector(_yazu_floatForKey:));
		SwizzleInstanceMethod(self, @selector(stringForKey:), @selector(_yazu_stringForKey:));
		SwizzleInstanceMethod(self, @selector(dataForKey:), @selector(_yazu_dataForKey:));
		SwizzleInstanceMethod(self, @selector(URLForKey:), @selector(_yazu_URLForKey:));

		SwizzleInstanceMethod(self, @selector(dictionaryRepresentation), @selector(_yazu_dictionaryRepresentation));

		// NOTE: We intentionally do NOT remove overrides on removeObjectForKey:
		// global overrides persist until user removes them in the UI.
	});
}

- (instancetype)_yazu_initWithSuiteName:(NSString *)suitename {
	NSUserDefaults *ud = [self _yazu_initWithSuiteName:suitename];
	if (suitename.length) setSuiteName(ud, suitename);
	trackDefaults(ud);
	return ud;
}

- (id)_yazu_objectForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[DefaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) return ov;
	return [self _yazu_objectForKey:defaultName];
}

- (id)_yazu_objectForKeyedSubscript:(NSString *)key {
	return [self _yazu_objectForKey:key];
}

- (BOOL)_yazu_boolForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[DefaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) {
		if ([ov isKindOfClass:NSNumber.class]) return [ov boolValue];
		if ([ov isKindOfClass:NSString.class]) return [(NSString *)ov boolValue];
		return NO;
	}
	return [self _yazu_boolForKey:defaultName];
}

- (NSInteger)_yazu_integerForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[DefaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) {
		if ([ov isKindOfClass:NSNumber.class]) return [ov integerValue];
		if ([ov isKindOfClass:NSString.class]) return [(NSString *)ov integerValue];
		return 0;
	}
	return [self _yazu_integerForKey:defaultName];
}

- (double)_yazu_doubleForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[DefaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) {
		if ([ov isKindOfClass:NSNumber.class]) return [ov doubleValue];
		if ([ov isKindOfClass:NSString.class]) return [(NSString *)ov doubleValue];
		return 0.0;
	}
	return [self _yazu_doubleForKey:defaultName];
}

- (float)_yazu_floatForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[DefaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) {
		if ([ov isKindOfClass:NSNumber.class]) return [ov floatValue];
		if ([ov isKindOfClass:NSString.class]) return [(NSString *)ov floatValue];
		return 0.f;
	}
	return [self _yazu_floatForKey:defaultName];
}

- (NSString *)_yazu_stringForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[DefaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) {
		if ([ov isKindOfClass:NSString.class]) return ov;
		if ([ov respondsToSelector:@selector(stringValue)]) return [ov stringValue];
		return [ov description];
	}
	return [self _yazu_stringForKey:defaultName];
}

- (NSData *)_yazu_dataForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[DefaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) return [ov isKindOfClass:NSData.class] ? ov : nil;
	return [self _yazu_dataForKey:defaultName];
}

- (NSURL *)_yazu_URLForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[DefaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) {
		if ([ov isKindOfClass:NSURL.class]) return ov;
		if ([ov isKindOfClass:NSString.class]) return [NSURL URLWithString:ov];
		return nil;
	}
	return [self _yazu_URLForKey:defaultName];
}

- (NSDictionary *)_yazu_dictionaryRepresentation {
	NSMutableDictionary *dict = [[self _yazu_dictionaryRepresentation] mutableCopy] ?: [NSMutableDictionary new];
	NSString *suite = getSuiteName(self);
	NSDictionary *ov = [[DefaultsOverrideStore shared] allOverridesForSuite:suite];
	[dict addEntriesFromDictionary:ov];
	return dict;
}

@end

#pragma mark - UI

@interface YazuValueEditorVC : UIViewController
- (instancetype)initWithUserDefaults:(NSUserDefaults *)ud key:(NSString *)key;
@end

@interface YazuAllDefaultsVC : UITableViewController <UISearchResultsUpdating>
@end

@interface YazuOverlay : NSObject
+ (instancetype)shared;
- (void)installGesture;
- (void)toggle;
@end

#pragma mark - YazuOverlay

@implementation YazuOverlay {
	UIWindow *_overlayWindow;
	UINavigationController *_nav;
	UITapGestureRecognizer *_gesture;

	__weak UIWindow *_hostWindow;
	BOOL _shown;
}

+ (instancetype)shared {
	static YazuOverlay *s;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{ s = [YazuOverlay new]; });
	return s;
}

- (UIWindow *)appKeyWindowExcludingOverlay {
	for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
		if (![scene isKindOfClass:UIWindowScene.class]) continue;
		if (scene.activationState != UISceneActivationStateForegroundActive) continue;

		UIWindowScene *ws = (UIWindowScene *)scene;
		for (UIWindow *w in ws.windows) {
			if (w == _overlayWindow) continue;
			if (w.isKeyWindow) return w;
		}
		for (UIWindow *w in ws.windows)
			if (w != _overlayWindow) return w;
	}
	for (UIWindow *w in UIApplication.sharedApplication.windows) {
		if (w != _overlayWindow && w.isKeyWindow) return w;
	}
	return UIApplication.sharedApplication.windows.firstObject;
}

- (void)ensureOverlayWindow {
	if (_overlayWindow) return;

	UIWindowScene *scene = nil;
	for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
		if ([s isKindOfClass:UIWindowScene.class] && s.activationState == UISceneActivationStateForegroundActive) {
			scene = (UIWindowScene *)s;
			break;
		}
	}

	_overlayWindow = [[UIWindow alloc] initWithWindowScene:scene];
	_overlayWindow.windowLevel = UIWindowLevelAlert + 10;
	_overlayWindow.hidden = YES;

	YazuAllDefaultsVC *root = [YazuAllDefaultsVC new];
	_nav = [[UINavigationController alloc] initWithRootViewController:root];
	_overlayWindow.rootViewController = _nav;

	if (_gesture && ![_overlayWindow.gestureRecognizers containsObject:_gesture]) {
		[_overlayWindow addGestureRecognizer:_gesture];
	}
}

- (void)installGesture {
	dispatch_async(dispatch_get_main_queue(), ^{
		if (_gesture) return;

		_gesture = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleTap:)];
		_gesture.numberOfTouchesRequired = 3;
		_gesture.numberOfTapsRequired = 2;
		_gesture.cancelsTouchesInView = NO;

		// Attach to current windows; also re-attach when key window changes
		UIWindow *w = [self appKeyWindowExcludingOverlay];
		if (w) [w addGestureRecognizer:_gesture];

		[[NSNotificationCenter defaultCenter] addObserverForName:UIWindowDidBecomeKeyNotification
														  object:nil
														   queue:[NSOperationQueue mainQueue]
													  usingBlock:^(NSNotification *n) {
														  UIWindow *newW = (UIWindow *)n.object;
														  if (!newW) return;
														  if (_gesture && ![newW.gestureRecognizers containsObject:_gesture]) {
															  [newW addGestureRecognizer:_gesture];
														  }
													  }];

		[[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
														  object:nil
														   queue:[NSOperationQueue mainQueue]
													  usingBlock:^(__unused NSNotification *n) {
														  UIWindow *active = [self appKeyWindowExcludingOverlay];
														  if (active && _gesture && ![active.gestureRecognizers containsObject:_gesture]) {
															  [active addGestureRecognizer:_gesture];
														  }
													  }];
	});
}

- (void)handleTap:(UITapGestureRecognizer *)gr {
	if (gr.state == UIGestureRecognizerStateRecognized) [self toggle];
}

- (void)toggle {
	dispatch_async(dispatch_get_main_queue(), ^{
		[self ensureOverlayWindow];

		if (!_shown) {
			_hostWindow = [self appKeyWindowExcludingOverlay];
			_overlayWindow.hidden = NO;
			[_overlayWindow makeKeyAndVisible];
			_shown = YES;
		} else {
			_overlayWindow.hidden = YES;
			[_hostWindow makeKeyAndVisible];
			[_hostWindow makeKeyWindow];
			_shown = NO;
		}
	});
}

@end

#pragma mark - YazuAllDefaultsVC

@implementation YazuAllDefaultsVC {
	UISearchController *_search;
	BOOL _showOverriddenOnly;

	NSArray<NSString *> *_sections;
	NSDictionary<NSString *, NSArray<NSString *> *> *_keysBySection;
}

- (void)viewDidLoad {
	[super viewDidLoad];
	self.title = @"All NSUserDefaults";

	self.navigationItem.leftBarButtonItem =
		[[UIBarButtonItem alloc] initWithTitle:@"Close" style:UIBarButtonItemStyleDone target:self action:@selector(close)];

	self.navigationItem.rightBarButtonItems = @[
		[[UIBarButtonItem alloc] initWithTitle:@"Overridden" style:UIBarButtonItemStylePlain target:self action:@selector(toggleOverridden)],
		[[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(reloadModel)]
	];

	_search = [[UISearchController alloc] initWithSearchResultsController:nil];
	_search.searchResultsUpdater = self;
	_search.obscuresBackgroundDuringPresentation = NO;
	_search.searchBar.placeholder = @"Search keys";
	self.navigationItem.searchController = _search;
	self.navigationItem.hidesSearchBarWhenScrolling = NO;

	[self reloadModel];
}

- (void)close {
	[[YazuOverlay shared] toggle];
}

- (void)toggleOverridden {
	_showOverriddenOnly = !_showOverriddenOnly;
	self.navigationItem.rightBarButtonItems.firstObject.title = _showOverriddenOnly ? @"All" : @"Overridden";
	[self reloadModel];
}

- (NSArray<NSUserDefaults *> *)defaultsInstances {
	NSMutableArray *arr = [NSMutableArray new];
	[arr addObject:NSUserDefaults.standardUserDefaults];
	for (NSUserDefaults *ud in allTrackedDefaults()) {
		if (ud != NSUserDefaults.standardUserDefaults) [arr addObject:ud];
	}
	return arr;
}

- (NSUserDefaults *)defaultsForSection:(NSString *)sectionTitle {
	if ([sectionTitle isEqualToString:@"standard"]) return NSUserDefaults.standardUserDefaults;
	for (NSUserDefaults *ud in allTrackedDefaults()) {
		NSString *suite = getSuiteName(ud);
		if ([suite isEqualToString:sectionTitle]) return ud;
	}
	// Create on demand (safe for reading; also becomes tracked)
	return [[NSUserDefaults alloc] initWithSuiteName:sectionTitle];
}

- (void)reloadModel {
	NSString *q = _search.searchBar.text ?: @"";
	DefaultsOverrideStore *store = [DefaultsOverrideStore shared];

	NSMutableDictionary<NSString *, NSMutableSet<NSString *> *> *sets = [NSMutableDictionary new];

	for (NSUserDefaults *ud in [self defaultsInstances]) {
		NSString *suite = getSuiteName(ud);
		NSString *section = suite.length ? suite : @"standard";

		NSDictionary *merged = [ud dictionaryRepresentation];
		NSMutableSet *keySet = sets[section] ?: [NSMutableSet new];

		for (NSString *k in merged.allKeys) {
			if (q.length && [k rangeOfString:q options:NSCaseInsensitiveSearch].location == NSNotFound) continue;
			if (_showOverriddenOnly && ![store hasOverrideForSuite:suite key:k]) continue;
			[keySet addObject:k];
		}

		sets[section] = keySet;
	}

	NSArray *sections = [[sets allKeys] sortedArrayUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
	NSMutableDictionary *keysBySection = [NSMutableDictionary new];

	for (NSString *s in sections) {
		NSArray *keys = [sets[s].allObjects sortedArrayUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
		keysBySection[s] = keys;
	}

	_sections = sections;
	_keysBySection = keysBySection;

	[self.tableView reloadData];
}

- (void)updateSearchResultsForSearchController:(UISearchController *)searchController {
	(void)searchController;
	[self reloadModel];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
	return _sections.count;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
	return _sections[section];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
	return _keysBySection[_sections[section]].count;
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
	UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:@"k"];
	if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"k"];

	NSString *section = _sections[ip.section];
	NSString *key = _keysBySection[section][ip.row];

	NSUserDefaults *ud = [self defaultsForSection:section];
	NSString *suite = getSuiteName(ud);

	id val = [ud objectForKey:key];
	BOOL overridden = [[DefaultsOverrideStore shared] hasOverrideForSuite:suite key:key];

	cell.textLabel.text = key;
	cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;

	NSString *type = prettyType(val);
	NSString *desc = nil;

	if ([val isKindOfClass:NSData.class]) desc = [NSString stringWithFormat:@"<Data %lu bytes>", (unsigned long)[(NSData *)val length]];
	else if ([val isKindOfClass:NSArray.class])
		desc = [NSString stringWithFormat:@"Array (%lu)", (unsigned long)[(NSArray *)val count]];
	else if ([val isKindOfClass:NSDictionary.class])
		desc = [NSString stringWithFormat:@"Dictionary (%lu)", (unsigned long)[(NSDictionary *)val count]];
	else
		desc = val ? [val description] : @"(nil)";

	cell.detailTextLabel.text = overridden ? [NSString stringWithFormat:@"✅ Overridden • %@ • %@", type, desc]
										   : [NSString stringWithFormat:@"%@ • %@", type, desc];
	cell.detailTextLabel.numberOfLines = 2;

	return cell;
}

- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip {
	[tv deselectRowAtIndexPath:ip animated:YES];

	NSString *section = _sections[ip.section];
	NSString *key = _keysBySection[section][ip.row];
	NSUserDefaults *ud = [self defaultsForSection:section];

	YazuValueEditorVC *editor = [[YazuValueEditorVC alloc] initWithUserDefaults:ud key:key];
	[self.navigationController pushViewController:editor animated:YES];
}

@end

#pragma mark - YazuValueEditorVC

@interface YazuValueEditorVC ()
@property (nonatomic, strong) NSUserDefaults *ud;
@property (nonatomic, copy) NSString *key;

@property (nonatomic, strong) UILabel *typeLabel;

@property (nonatomic, strong) UISwitch *boolSwitch;
@property (nonatomic, strong) UITextField *textField;  // string/number/url
@property (nonatomic, strong) UITextView *textView;	 // array/dict/data
@property (nonatomic, strong) UISegmentedControl *numberMode;  // int/double
@end

@implementation YazuValueEditorVC

- (instancetype)initWithUserDefaults:(NSUserDefaults *)ud key:(NSString *)key {
	if ((self = [super init])) {
		_ud = ud;
		_key = [key copy];
	}
	return self;
}

- (void)viewDidLoad {
	[super viewDidLoad];
	self.title = self.key;
	self.view.backgroundColor = UIColor.systemBackgroundColor;

	self.navigationItem.rightBarButtonItems = @[
		[[UIBarButtonItem alloc] initWithTitle:@"Remove Override" style:UIBarButtonItemStylePlain target:self action:@selector(removeOverride)],
		[[UIBarButtonItem alloc] initWithTitle:@"Save" style:UIBarButtonItemStyleDone target:self action:@selector(saveOverride)]
	];

	id current = [self.ud objectForKey:self.key];
	NSString *type = prettyType(current);

	UILabel *typeLabel = [UILabel new];
	typeLabel.translatesAutoresizingMaskIntoConstraints = NO;
	typeLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
	typeLabel.textColor = UIColor.secondaryLabelColor;
	typeLabel.text = [NSString stringWithFormat:@"Type: %@", type];
	[self.view addSubview:typeLabel];
	self.typeLabel = typeLabel;

	// BOOL
	if ([current isKindOfClass:NSNumber.class] && isBoolNumber(current)) {
		UISwitch *sw = [UISwitch new];
		sw.translatesAutoresizingMaskIntoConstraints = NO;
		sw.on = [(NSNumber *)current boolValue];
		[self.view addSubview:sw];
		self.boolSwitch = sw;

		[NSLayoutConstraint activateConstraints:@[
			[typeLabel.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:16],
			[typeLabel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
			[sw.topAnchor constraintEqualToAnchor:typeLabel.bottomAnchor constant:18],
			[sw.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
		]];
		return;
	}

	// Number
	if ([current isKindOfClass:NSNumber.class]) {
		UISegmentedControl *seg = [[UISegmentedControl alloc] initWithItems:@[@"Int", @"Double"]];
		seg.translatesAutoresizingMaskIntoConstraints = NO;
		seg.selectedSegmentIndex = 0;
		[self.view addSubview:seg];
		self.numberMode = seg;

		UITextField *tf = [UITextField new];
		tf.translatesAutoresizingMaskIntoConstraints = NO;
		tf.borderStyle = UITextBorderStyleRoundedRect;
		tf.keyboardType = UIKeyboardTypeNumbersAndPunctuation;
		tf.text = [current description];
		tf.placeholder = @"Enter number";
		[self.view addSubview:tf];
		self.textField = tf;

		[NSLayoutConstraint activateConstraints:@[
			[typeLabel.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:16],
			[typeLabel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
			[seg.topAnchor constraintEqualToAnchor:typeLabel.bottomAnchor constant:16],
			[seg.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
			[seg.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
			[tf.topAnchor constraintEqualToAnchor:seg.bottomAnchor constant:16],
			[tf.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
			[tf.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
		]];
		return;
	}

	// String / URL / nil
	if ([current isKindOfClass:NSString.class] || [current isKindOfClass:NSURL.class] || current == nil) {
		UITextField *tf = [UITextField new];
		tf.translatesAutoresizingMaskIntoConstraints = NO;
		tf.borderStyle = UITextBorderStyleRoundedRect;
		tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
		tf.autocorrectionType = UITextAutocorrectionTypeNo;
		tf.text = [current isKindOfClass:NSURL.class] ? [(NSURL *)current absoluteString] : ([current isKindOfClass:NSString.class] ? current : @"");
		tf.placeholder = [current isKindOfClass:NSURL.class] ? @"Enter URL string" : @"Enter string";
		[self.view addSubview:tf];
		self.textField = tf;

		[NSLayoutConstraint activateConstraints:@[
			[typeLabel.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:16],
			[typeLabel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
			[tf.topAnchor constraintEqualToAnchor:typeLabel.bottomAnchor constant:16],
			[tf.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
			[tf.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
		]];
		return;
	}

	// Arrays / Dictionaries / Data
	UITextView *tv = [UITextView new];
	tv.translatesAutoresizingMaskIntoConstraints = NO;
	tv.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
	tv.layer.borderWidth = 1;
	tv.layer.cornerRadius = 10;
	tv.layer.borderColor = UIColor.separatorColor.CGColor;
	[self.view addSubview:tv];
	self.textView = tv;

	NSString *initial = @"";

	if ([current isKindOfClass:NSData.class]) {
		initial = dataToBase64((NSData *)current);
		self.typeLabel.text = @"Type: Data (Base64)";
	} else if ([current isKindOfClass:NSArray.class] || [current isKindOfClass:NSDictionary.class]) {
		initial = jsonPrettyString(current);
		if (!initial.length) {
			NSData *plist = [NSPropertyListSerialization dataWithPropertyList:current format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
			if (plist) initial = [[NSString alloc] initWithData:plist encoding:NSUTF8StringEncoding] ?: @"";
		}
	} else {
		initial = [current description] ?: @"";
	}

	tv.text = initial;

	[NSLayoutConstraint activateConstraints:@[
		[typeLabel.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:16],
		[typeLabel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
		[tv.topAnchor constraintEqualToAnchor:typeLabel.bottomAnchor constant:16],
		[tv.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
		[tv.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
		[tv.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-16],
	]];
}

- (void)saveOverride {
	NSString *suite = getSuiteName(self.ud);
	id current = [self.ud objectForKey:self.key];
	id newValue = nil;

	if (self.boolSwitch) {
		newValue = @(self.boolSwitch.on);
	} else if (self.numberMode && self.textField) {
		NSString *t = self.textField.text ?: @"";
		newValue = (self.numberMode.selectedSegmentIndex == 0) ? @([t longLongValue]) : @([t doubleValue]);
	} else if (self.textField) {
		// if current is URL, keep URL type
		if ([current isKindOfClass:NSURL.class]) {
			NSURL *url = [NSURL URLWithString:(self.textField.text ?: @"")];
			if (!url && (self.textField.text ?: @"").length) {
				[self showError:@"Invalid URL."];
				return;
			}
			newValue = url ?: @"";
		} else {
			newValue = self.textField.text ?: @"";
		}
	} else if (self.textView) {
		if ([current isKindOfClass:NSData.class]) {
			NSData *d = base64ToData(self.textView.text ?: @"");
			if (!d) {
				[self showError:@"Invalid Base64."];
				return;
			}
			newValue = d;
		} else {
			id obj = parseJSONOrPlist(self.textView.text ?: @"");
			if (!obj) {
				[self showError:@"Invalid JSON or plist (must be array/dictionary)."];
				return;
			}
			newValue = obj;
		}
	}

	// GLOBAL override: always stored; getters return it every time
	[[DefaultsOverrideStore shared] setOverride:newValue suite:suite key:self.key];

	// Optional: also write underlying value (helps apps that immediately re-read / rely on didChange notifications)
	@try {
		if ([newValue isKindOfClass:NSURL.class]) {
			// NSUserDefaults expects property-list types; URL isn't property list.
			// Store URL as string in underlying defaults, but override will still return NSURL via our getter hook.
			[self.ud setObject:[(NSURL *)newValue absoluteString] forKey:self.key];
		} else if ([newValue isKindOfClass:NSString.class] ||
			[newValue isKindOfClass:NSNumber.class] ||
			[newValue isKindOfClass:NSDate.class] ||
			[newValue isKindOfClass:NSData.class] ||
			[newValue isKindOfClass:NSArray.class] ||
			[newValue isKindOfClass:NSDictionary.class]) {
			[self.ud setObject:newValue forKey:self.key];
		}
	}
	@catch (__unused NSException *e) {
	}

	[self.navigationController popViewControllerAnimated:YES];
}

- (void)removeOverride {
	NSString *suite = getSuiteName(self.ud);
	[[DefaultsOverrideStore shared] removeOverrideForSuite:suite key:self.key];
	[self.navigationController popViewControllerAnimated:YES];
}

- (void)showError:(NSString *)msg {
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Error" message:msg preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

@end

#pragma mark - Entry

__attribute__((constructor)) static void DefaultsOverrideDebugEntry(void) {
	@autoreleasepool {
		dispatch_async(dispatch_get_main_queue(), ^{
			[[YazuOverlay shared] installGesture];
		});
	}
}
