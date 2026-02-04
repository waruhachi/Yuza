#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

#pragma mark - Utilities

static inline BOOL isBoolNumber(id obj) {
	if (![obj isKindOfClass:NSNumber.class]) return NO;
	CFTypeID boolID = CFBooleanGetTypeID();
	return CFGetTypeID((__bridge CFTypeRef)obj) == boolID;
}

static inline NSString *suiteKey(NSString *suite) {
	return suite.length ? [@"suite:" stringByAppendingString:suite] : @"standard";
}

static const void *kSuiteNameKey = &kSuiteNameKey;

static inline NSString *getSuiteName(NSUserDefaults *ud) {
	return objc_getAssociatedObject(ud, kSuiteNameKey);
}
static inline void setSuiteName(NSUserDefaults *ud, NSString *suite) {
	objc_setAssociatedObject(ud, kSuiteNameKey, suite, OBJC_ASSOCIATION_COPY_NONATOMIC);
}

#pragma mark - Track Loaded Defaults

static NSHashTable<NSUserDefaults *> *gTrackedDefaults;
static dispatch_queue_t gTrackQ;

static void trackDefaults(NSUserDefaults *ud) {
	if (!ud) return;
	dispatch_async(gTrackQ, ^{
		if (!gTrackedDefaults) gTrackedDefaults = [NSHashTable weakObjectsHashTable];
		[gTrackedDefaults addObject:ud];
	});
}

static NSArray<NSUserDefaults *> *allTrackedDefaults(void) {
	__block NSArray *arr = nil;
	dispatch_sync(gTrackQ, ^{
		arr = gTrackedDefaults.allObjects ?: @[];
	});
	return arr;
}

#pragma mark - Keychain Override Store (Global Overrides)

@interface defaultsOverrideStore : NSObject
+ (instancetype)shared;

- (id)overrideForSuite:(NSString *)suite key:(NSString *)key;
- (BOOL)hasOverrideForSuite:(NSString *)suite key:(NSString *)key;
- (void)setOverride:(id)value suite:(NSString *)suite key:(NSString *)key;
- (void)removeOverrideForSuite:(NSString *)suite key:(NSString *)key;

- (NSDictionary *)allOverridesForSuite:(NSString *)suite;
@end

@implementation defaultsOverrideStore {
	NSMutableDictionary *_cache;  // suiteKey -> { key: value }
	dispatch_queue_t _q;
}

+ (instancetype)shared {
	static defaultsOverrideStore *s;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		s = [defaultsOverrideStore new];
	});
	return s;
}

static NSString *const kService = @"moe.waru.yazu.defaults.override";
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
		SecItemAdd((__bridge CFDictionaryRef)add, NULL);
	}
}

- (instancetype)init {
	if ((self = [super init])) {
		_q = dispatch_queue_create("moe.waru.yazu.defaults.override.store", DISPATCH_QUEUE_SERIAL);
		_cache = [[[self.class loadBlob] mutableCopy] ?: @{} mutableCopy];
	}
	return self;
}

- (id)overrideForSuite:(NSString *)suite key:(NSString *)key {
	if (!key.length) return nil;
	__block id val = nil;
	dispatch_sync(_q, ^{
		NSDictionary *suiteDict = _cache[suiteKey(suite)];
		val = suiteDict[key];
	});
	return val;
}

- (BOOL)hasOverrideForSuite:(NSString *)suite key:(NSString *)key {
	return [self overrideForSuite:suite key:key] != nil;
}

- (NSDictionary *)allOverridesForSuite:(NSString *)suite {
	__block NSDictionary *out = nil;
	dispatch_sync(_q, ^{
		out = [_cache[suiteKey(suite)] copy] ?: @{};
	});
	return out;
}

- (void)setOverride:(id)value suite:(NSString *)suite key:(NSString *)key {
	if (!key.length) return;
	dispatch_async(_q, ^{
		NSString *sk = suiteKey(suite);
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

#pragma mark - UI: Editor Helpers

static NSString *prettyType(id v) {
	if (!v) return @"nil";
	if ([v isKindOfClass:NSString.class]) return @"String";
	if ([v isKindOfClass:NSNumber.class]) return isBoolNumber(v) ? @"Bool" : @"Number";
	if ([v isKindOfClass:NSArray.class]) return @"Array";
	if ([v isKindOfClass:NSDictionary.class]) return @"Dictionary";
	if ([v isKindOfClass:NSData.class]) return @"Data";
	if ([v isKindOfClass:NSDate.class]) return @"Date";
	return NSStringFromClass([v class]);
}

static NSString *dataToBase64(NSData *d) {
	return [d base64EncodedStringWithOptions:0] ?: @"";
}

static NSData *base64ToData(NSString *s) {
	return [[NSData alloc] initWithBase64EncodedString:s options:0];
}

static NSString *jsonObjectString(id obj) {
	if (!obj) return @"";
	if (![NSJSONSerialization isValidJSONObject:obj]) return @"";
	NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:NSJSONWritingPrettyPrinted error:nil];
	return data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
}

static id parseJSONOrPlist(NSString *text) {
	if (!text.length) return nil;
	NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];

	// Try JSON first
	id json = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:nil];
	if (json && ([json isKindOfClass:NSArray.class] || [json isKindOfClass:NSDictionary.class])) return json;

	// Try plist
	id plist = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListMutableContainers format:nil error:nil];
	if (plist && ([plist isKindOfClass:NSArray.class] || [plist isKindOfClass:NSDictionary.class])) return plist;

	return nil;
}

#pragma mark - UI Controllers

@interface YazuKeysVC : UITableViewController <UISearchResultsUpdating>
- (instancetype)initWithUserDefaults:(NSUserDefaults *)ud title:(NSString *)title;
@end

@interface YazuSuitesVC : UITableViewController
@end

@interface YazuValueEditorVC : UIViewController
- (instancetype)initWithUserDefaults:(NSUserDefaults *)ud key:(NSString *)key;
@end

#pragma mark - Overlay Controller

@interface YazuDefaultsOverlay : NSObject
+ (instancetype)shared;
- (void)installGesture;
- (void)toggle;
@end

@implementation YazuDefaultsOverlay {
	UIWindow *_overlayWindow;
	UINavigationController *_nav;
	UITapGestureRecognizer *_gesture;
}

+ (instancetype)shared {
	static YazuDefaultsOverlay *s;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{ s = [YazuDefaultsOverlay new]; });
	return s;
}

- (UIWindow *)currentKeyWindow {
	for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
		if (![scene isKindOfClass:UIWindowScene.class]) continue;
		if (scene.activationState != UISceneActivationStateForegroundActive) continue;

		UIWindowScene *ws = (UIWindowScene *)scene;
		for (UIWindow *w in ws.windows)
			if (w.isKeyWindow) return w;
		return ws.windows.firstObject;
	}
	return UIApplication.sharedApplication.windows.firstObject;
}

- (void)installGesture {
	dispatch_async(dispatch_get_main_queue(), ^{
		if (_gesture) return;

		UIWindow *w = [self currentKeyWindow];
		if (!w) return;

		_gesture = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handle:)];
		_gesture.numberOfTouchesRequired = 3;
		_gesture.numberOfTapsRequired = 2;
		_gesture.cancelsTouchesInView = NO;

		[w addGestureRecognizer:_gesture];

		[[NSNotificationCenter defaultCenter] addObserverForName:UIWindowDidBecomeKeyNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *n) {
			UIWindow *newW = (UIWindow *)n.object;
			if (newW && _gesture && ![newW.gestureRecognizers containsObject:_gesture]) {
				[newW addGestureRecognizer:_gesture];
			}
		}];
	});
}

- (void)handle:(UITapGestureRecognizer *)gr {
	if (gr.state == UIGestureRecognizerStateRecognized) [self toggle];
}

- (void)ensureWindow {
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

	YazuSuitesVC *root = [YazuSuitesVC new];
	_nav = [[UINavigationController alloc] initWithRootViewController:root];
	_overlayWindow.rootViewController = _nav;
}

- (void)toggle {
	dispatch_async(dispatch_get_main_queue(), ^{
		[self ensureWindow];
		_overlayWindow.hidden = !_overlayWindow.hidden;
		if (!_overlayWindow.hidden) {
			[_overlayWindow makeKeyAndVisible];
		} else {
			[[self currentKeyWindow] makeKeyWindow];
		}
	});
}

@end

#pragma mark - Suites VC

@implementation YazuSuitesVC {
	NSArray<NSUserDefaults *> *_defaults;
	NSArray<NSString *> *_titles;
}

- (void)viewDidLoad {
	[super viewDidLoad];
	self.title = @"NSUserDefaults";

	self.navigationItem.leftBarButtonItem =
		[[UIBarButtonItem alloc] initWithTitle:@"Close" style:UIBarButtonItemStyleDone target:self action:@selector(close)];

	self.navigationItem.rightBarButtonItem =
		[[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(reloadData)];

	[self reloadData];
}

- (void)close {
	[[YazuDefaultsOverlay shared] toggle];
}

- (void)reloadData {
	NSMutableArray *defs = [NSMutableArray new];
	NSMutableArray *titles = [NSMutableArray new];

	[defs addObject:NSUserDefaults.standardUserDefaults];
	[titles addObject:@"standard"];

	for (NSUserDefaults *ud in allTrackedDefaults()) {
		if (ud == NSUserDefaults.standardUserDefaults) continue;
		NSString *suite = getSuiteName(ud) ?: @"(unknown suite)";
		[defs addObject:ud];
		[titles addObject:suite];
	}

	_defaults = defs;
	_titles = titles;
	[self.tableView reloadData];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
	return _defaults.count;
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
	UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:@"suite"];
	if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"suite"];

	NSUserDefaults *ud = _defaults[ip.row];
	NSString *title = _titles[ip.row];

	cell.textLabel.text = title;
	cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;

	NSDictionary *merged = [ud dictionaryRepresentation];
	NSString *suite = getSuiteName(ud);
	NSUInteger ovCount = [[[defaultsOverrideStore shared] allOverridesForSuite:suite] count];

	cell.detailTextLabel.text = [NSString stringWithFormat:@"%lu keys • %lu overridden",
										  (unsigned long)merged.count, (unsigned long)ovCount];
	return cell;
}

- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip {
	[tv deselectRowAtIndexPath:ip animated:YES];
	YazuKeysVC *vc = [[YazuKeysVC alloc] initWithUserDefaults:_defaults[ip.row] title:_titles[ip.row]];
	[self.navigationController pushViewController:vc animated:YES];
}

@end

#pragma mark - Keys VC (Search + Overridden Toggle)

@implementation YazuKeysVC {
	NSUserDefaults *_ud;
	NSString *_titleText;

	NSArray<NSString *> *_allKeys;
	NSArray<NSString *> *_filteredKeys;

	UISearchController *_search;
	BOOL _showOverriddenOnly;
}

- (instancetype)initWithUserDefaults:(NSUserDefaults *)ud title:(NSString *)title {
	if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
		_ud = ud;
		_titleText = title;
		_showOverriddenOnly = NO;
	}
	return self;
}

- (void)viewDidLoad {
	[super viewDidLoad];
	self.title = _titleText;

	_search = [[UISearchController alloc] initWithSearchResultsController:nil];
	_search.searchResultsUpdater = self;
	_search.obscuresBackgroundDuringPresentation = NO;
	_search.searchBar.placeholder = @"Search keys";
	self.navigationItem.searchController = _search;
	self.navigationItem.hidesSearchBarWhenScrolling = NO;

	self.navigationItem.rightBarButtonItems = @[
		[[UIBarButtonItem alloc] initWithTitle:@"Overridden" style:UIBarButtonItemStylePlain target:self action:@selector(toggleOverriddenOnly)],
		[[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(reloadKeys)]
	];

	[self reloadKeys];
}

- (void)toggleOverriddenOnly {
	_showOverriddenOnly = !_showOverriddenOnly;
	self.navigationItem.rightBarButtonItems.firstObject.title = _showOverriddenOnly ? @"All" : @"Overridden";
	[self applyFilters];
}

- (void)reloadKeys {
	NSDictionary *merged = [_ud dictionaryRepresentation];	// merged via hook
	_allKeys = [[merged allKeys] sortedArrayUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
	[self applyFilters];
}

- (void)applyFilters {
	NSString *q = _search.searchBar.text ?: @"";
	NSString *suite = getSuiteName(_ud);
	defaultsOverrideStore *store = [defaultsOverrideStore shared];

	NSMutableArray *out = [NSMutableArray new];
	for (NSString *k in _allKeys) {
		if (_showOverriddenOnly && ![store hasOverrideForSuite:suite key:k]) continue;
		if (q.length && [k rangeOfString:q options:NSCaseInsensitiveSearch].location == NSNotFound) continue;
		[out addObject:k];
	}
	_filteredKeys = out;
	[self.tableView reloadData];
}

- (void)updateSearchResultsForSearchController:(UISearchController *)searchController {
	(void)searchController;
	[self applyFilters];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
	return _filteredKeys.count;
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
	UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:@"key"];
	if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"key"];

	NSString *key = _filteredKeys[ip.row];
	NSString *suite = getSuiteName(_ud);

	id val = [_ud objectForKey:key];
	BOOL overridden = [[defaultsOverrideStore shared] hasOverrideForSuite:suite key:key];

	cell.textLabel.text = key;
	cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;

	NSString *type = prettyType(val);
	NSString *desc = nil;
	if ([val isKindOfClass:NSData.class]) {
		desc = [NSString stringWithFormat:@"<Data %lu bytes>", (unsigned long)[(NSData *)val length]];
	} else if ([val isKindOfClass:NSDictionary.class] || [val isKindOfClass:NSArray.class]) {
		desc = [NSString stringWithFormat:@"%@ (%lu)", type, (unsigned long)[(NSArray *)val count]];
	} else {
		desc = val ? [val description] : @"(nil)";
	}

	cell.detailTextLabel.text = overridden ? [NSString stringWithFormat:@"✅ Overridden • %@ • %@", type, desc]
										   : [NSString stringWithFormat:@"%@ • %@", type, desc];
	cell.detailTextLabel.numberOfLines = 2;

	return cell;
}

- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip {
	[tv deselectRowAtIndexPath:ip animated:YES];
	NSString *key = _filteredKeys[ip.row];
	YazuValueEditorVC *editor = [[YazuValueEditorVC alloc] initWithUserDefaults:_ud key:key];
	[self.navigationController pushViewController:editor animated:YES];
}

@end

#pragma mark - Type-aware Editor

@interface YazuValueEditorVC ()
@property (nonatomic, strong) NSUserDefaults *ud;
@property (nonatomic, copy) NSString *key;

@property (nonatomic, strong) UILabel *typeLabel;

@property (nonatomic, strong) UISwitch *boolSwitch;
@property (nonatomic, strong) UITextField *textField;  // strings & numbers
@property (nonatomic, strong) UITextView *textView;	 // arrays/dicts/data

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
	self.view.backgroundColor = [UIColor systemBackgroundColor];

	self.navigationItem.rightBarButtonItems = @[
		[[UIBarButtonItem alloc] initWithTitle:@"Remove Override" style:UIBarButtonItemStylePlain target:self action:@selector(removeOverride)],
		[[UIBarButtonItem alloc] initWithTitle:@"Save" style:UIBarButtonItemStyleDone target:self action:@selector(saveOverride)]
	];

	id current = [self.ud objectForKey:self.key];
	NSString *type = prettyType(current);

	UILabel *typeLabel = [[UILabel alloc] initWithFrame:CGRectZero];
	typeLabel.translatesAutoresizingMaskIntoConstraints = NO;
	typeLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
	typeLabel.textColor = [UIColor secondaryLabelColor];
	typeLabel.text = [NSString stringWithFormat:@"Type: %@", type];
	[self.view addSubview:typeLabel];
	self.typeLabel = typeLabel;

	// Decide editor UI based on type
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

	if ([current isKindOfClass:NSString.class] || current == nil) {
		UITextField *tf = [UITextField new];
		tf.translatesAutoresizingMaskIntoConstraints = NO;
		tf.borderStyle = UITextBorderStyleRoundedRect;
		tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
		tf.autocorrectionType = UITextAutocorrectionTypeNo;
		tf.text = [current isKindOfClass:NSString.class] ? current : @"";
		tf.placeholder = @"Enter string";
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

	// Arrays/Dicts/Data: TextView editor
	UITextView *tv = [UITextView new];
	tv.translatesAutoresizingMaskIntoConstraints = NO;
	tv.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
	tv.layer.borderWidth = 1;
	tv.layer.cornerRadius = 10;
	tv.layer.borderColor = [UIColor separatorColor].CGColor;
	[self.view addSubview:tv];
	self.textView = tv;

	NSString *initialText = @"";
	if ([current isKindOfClass:NSData.class]) {
		initialText = dataToBase64((NSData *)current);
		self.typeLabel.text = @"Type: Data (Base64)";
	} else if ([current isKindOfClass:NSArray.class] || [current isKindOfClass:NSDictionary.class]) {
		initialText = jsonObjectString(current);
		if (!initialText.length) {
			NSData *plist = [NSPropertyListSerialization dataWithPropertyList:current format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
			if (plist) initialText = [[NSString alloc] initWithData:plist encoding:NSUTF8StringEncoding] ?: @"";
		}
	} else {
		initialText = [current description] ?: @"";
	}
	tv.text = initialText;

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
		if (self.numberMode.selectedSegmentIndex == 0) {
			newValue = @([t longLongValue]);
		} else {
			newValue = @([t doubleValue]);
		}
	} else if (self.textField) {
		newValue = self.textField.text ?: @"";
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
				[self showError:@"Invalid JSON or plist. Please enter a valid array/dictionary."];
				return;
			}
			newValue = obj;
		}
	}

	// Global override: always store; getters will always return this value
	[[defaultsOverrideStore shared] setOverride:newValue suite:suite key:self.key];

	// Optional: write underlying value too (keeps some apps “happy”), but override remains global anyway.
	// This is safe because our getters always return the override afterward.
	// If you don't want this, comment it out.
	@try {
		if ([newValue isKindOfClass:NSData.class]) {
			[self.ud setObject:newValue forKey:self.key];
		} else if ([newValue isKindOfClass:NSArray.class] || [newValue isKindOfClass:NSDictionary.class] || [newValue isKindOfClass:NSString.class] || [newValue isKindOfClass:NSNumber.class] || [newValue isKindOfClass:NSDate.class]) {
			[self.ud setObject:newValue forKey:self.key];
		}
	}
	@catch (__unused NSException *e) {
	}

	[self.navigationController popViewControllerAnimated:YES];
}

- (void)removeOverride {
	NSString *suite = getSuiteName(self.ud);
	[[defaultsOverrideStore shared] removeOverrideForSuite:suite key:self.key];
	[self.navigationController popViewControllerAnimated:YES];
}

- (void)showError:(NSString *)msg {
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Error" message:msg preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

@end

#pragma mark - Logos Hooks: NSUserDefaults (Global Overrides)

%hook NSUserDefaults

- (instancetype)initWithSuiteName:(NSString *)suitename {
	id ud = %orig;
	if (suitename.length) setSuiteName(ud, suitename);
	trackDefaults(ud);
	return ud;
}

- (id)objectForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[defaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) return ov;
	return %orig;
}

// Typed getters: these ensure the app gets the expected primitive types
- (BOOL)boolForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[defaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) {
		if (isBoolNumber(ov)) return [ov boolValue];
		if ([ov isKindOfClass:NSNumber.class]) return [ov boolValue];
		if ([ov isKindOfClass:NSString.class]) return [((NSString *)ov) boolValue];
	}
	return %orig;
}

- (NSInteger)integerForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[defaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) {
		if ([ov isKindOfClass:NSNumber.class]) return [ov integerValue];
		if ([ov isKindOfClass:NSString.class]) return [((NSString *)ov) integerValue];
	}
	return %orig;
}

- (double)doubleForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[defaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) {
		if ([ov isKindOfClass:NSNumber.class]) return [ov doubleValue];
		if ([ov isKindOfClass:NSString.class]) return [((NSString *)ov) doubleValue];
	}
	return %orig;
}

- (NSString *)stringForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[defaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) {
		if ([ov isKindOfClass:NSString.class]) return ov;
		if ([ov respondsToSelector:@selector(stringValue)]) return [ov stringValue];
		return [ov description];
	}
	return %orig;
}

- (NSData *)dataForKey:(NSString *)defaultName {
	NSString *suite = getSuiteName(self);
	id ov = [[defaultsOverrideStore shared] overrideForSuite:suite key:defaultName];
	if (ov != nil) return [ov isKindOfClass:NSData.class] ? ov : nil;
	return %orig;
}

// Merge overrides into enumeration view
- (NSDictionary *)dictionaryRepresentation {
	NSMutableDictionary *dict = [[%orig mutableCopy] ?: @{} mutableCopy];
	NSString *suite = getSuiteName(self);
	NSDictionary *ov = [[defaultsOverrideStore shared] allOverridesForSuite:suite];
	[dict addEntriesFromDictionary:ov];
	return dict;
}

// Global override behavior: app can't delete overrides by removing keys/domains.
// We allow original delete for app behavior, but overrides remain in Keychain.
- (void)removeObjectForKey:(NSString *)defaultName {
	%orig;
	// Don't remove override here — overrides are global until user removes them in UI.
}

%end

#pragma mark - Startup

%ctor {
	@autoreleasepool {
		gTrackQ = dispatch_queue_create("com.rd.defaults.track", DISPATCH_QUEUE_SERIAL);
		trackDefaults([NSUserDefaults standardUserDefaults]);

		dispatch_async(dispatch_get_main_queue(), ^{
			[[YazuDefaultsOverlay shared] installGesture];
		});
	}
}
