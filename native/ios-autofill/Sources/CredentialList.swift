import UIKit

final class CredentialList: UITableViewController, UISearchBarDelegate {
  var onPick: ((Suggestion) -> Void)?
  var onCancel: (() -> Void)?
  private var sections: [(title: String?, items: [Suggestion])] = []
  private let search = UISearchBar()
  private var onSearch: ((String) -> Void)?
  private let spinner = UIActivityIndicatorView(style: .medium)

  override func viewDidLoad() {
    super.viewDidLoad()
    title = "rs-pass"
    navigationItem.leftBarButtonItem = UIBarButtonItem(
      systemItem: .cancel, primaryAction: UIAction { [weak self] _ in self?.onCancel?() })
    search.searchTextField.accessibilityIdentifier = "rs-pass-login-search"
    search.placeholder = String(localized: "Search logins")
    search.autocapitalizationType = .none
    search.autocorrectionType = .no
    search.spellCheckingType = .no
    search.delegate = self
    tableView.keyboardDismissMode = .onDrag
    tableView.register(UITableViewCell.self, forCellReuseIdentifier: "entry")
  }

  func show(
    _ suggestions: [Suggestion], empty: String? = nil, otherCodes: (() -> Void)? = nil,
    unlockSearch: (() -> Void)? = nil
  ) {
    let message = empty ?? String(localized: "No matching logins in rs-pass.")
    let unlock = String(localized: "Unlock to search all logins")
    if suggestions.isEmpty, let unlockSearch {
      return show(message: message, action: (unlock, unlockSearch))
    }
    resetSearch()
    tableView.tableHeaderView = unlockSearch.map { button(unlock, $0) }
    tableView.tableFooterView = otherCodes.map { button(String(localized: "Other counter codes"), $0) }
    sections = [(nil, suggestions)]
    tableView.backgroundView = suggestions.isEmpty ? note(message) : nil
    tableView.reloadData()
  }

  private func button(_ title: String, _ handler: @escaping () -> Void) -> UIButton {
    let button = UIButton(type: .system, primaryAction: UIAction(title: title) { _ in handler() })
    button.frame.size.height = max(44, button.intrinsicContentSize.height)
    return button
  }

  func showPasswords(
    matches: [Suggestion], picker: PasswordPicker, query: String,
    onSearch: @escaping (String) -> Void
  ) {
    guard query == (search.text ?? "") else { return }
    self.onSearch = onSearch
    tableView.tableHeaderView = nil
    tableView.tableFooterView = nil
    if navigationItem.titleView !== search { navigationItem.titleView = search }
    let browsing = query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    if browsing {
      sections = [
        (String(localized: "Matches"), matches),
        (String(localized: "Favorites"), picker.favorites),
        (String(localized: "Recently used"), picker.recent),
      ]
    } else {
      sections = [(nil, picker.results)]
    }
    sections.removeAll { $0.items.isEmpty }
    let empty = browsing
      ? String(localized: "No matching logins. Search all logins above.")
      : String(localized: "No logins found.")
    tableView.backgroundView = sections.isEmpty ? note(empty) : nil
    tableView.reloadData()
    tableView.setContentOffset(CGPoint(x: 0, y: -tableView.adjustedContentInset.top), animated: false)
  }

  func searchBar(_ searchBar: UISearchBar, textDidChange searchText: String) {
    guard let onSearch else { return }
    sections = []
    tableView.backgroundView = nil
    tableView.reloadData()
    onSearch(searchText)
  }

  func searchBarSearchButtonClicked(_ searchBar: UISearchBar) {
    searchBar.resignFirstResponder()
  }

  private func resetSearch() {
    onSearch = nil
    search.resignFirstResponder()
    search.text = nil
    navigationItem.titleView = nil
    tableView.tableHeaderView = nil
  }

  /// `action`: one button under the message (title, handler).
  func show(message: String, action: (String, () -> Void)? = nil) {
    resetSearch()
    tableView.tableFooterView = nil
    sections = []
    tableView.backgroundView = note(message, action: action)
    tableView.reloadData()
  }

  var busy: Bool = false {
    didSet {
      navigationItem.rightBarButtonItem = busy ? UIBarButtonItem(customView: spinner) : nil
      busy ? spinner.startAnimating() : spinner.stopAnimating()
      search.searchTextField.isEnabled = !busy
      tableView.isUserInteractionEnabled = !busy
    }
  }

  override func numberOfSections(in tableView: UITableView) -> Int {
    sections.count
  }

  override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
    sections[section].title
  }

  override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
    sections[section].items.count
  }

  func context(for row: Suggestion) -> String {
    row.context(in: sections.flatMap(\.items))
  }

  override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath)
    -> UITableViewCell
  {
    let item = sections[indexPath.section].items[indexPath.row]
    let cell = tableView.dequeueReusableCell(withIdentifier: "entry", for: indexPath)
    var content = UIListContentConfiguration.subtitleCell()
    content.text = item.kind == .counterCode ? item.counterName : item.title
    switch item.kind {
    case .password, .username:
      content.secondaryText = item.username
      content.image = UIImage(systemName: "key")
    case .passkey:
      content.secondaryText = String(localized: "Passkey · \(item.username)")
      content.image = UIImage(systemName: "person.badge.key")
    case .oneTimeCode:
      content.secondaryText = String(localized: "One-time code · \(item.username)")
      content.image = UIImage(systemName: "clock")
    case .counterCode:
      content.secondaryText = String(localized: "HOTP · Generate next code · \(item.username)")
      content.image = UIImage(systemName: "arrow.clockwise")
    }
    let detail = context(for: item)
    if !detail.isEmpty {
      content.secondaryText = [content.secondaryText ?? "", detail].filter { !$0.isEmpty }.joined(separator: "\n")
      content.secondaryTextProperties.numberOfLines = 0
    }
    cell.contentConfiguration = content
    return cell
  }

  override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
    tableView.deselectRow(at: indexPath, animated: true)
    guard !busy, sections.indices.contains(indexPath.section),
      sections[indexPath.section].items.indices.contains(indexPath.row)
    else { return }
    let item = sections[indexPath.section].items[indexPath.row]
    search.resignFirstResponder()
    onPick?(item)
  }

  private func note(_ text: String, action: (String, () -> Void)? = nil) -> UIView {
    let label = UILabel()
    label.text = text
    label.numberOfLines = 0
    label.textAlignment = .center
    label.textColor = .secondaryLabel
    let stack = UIStackView(arrangedSubviews: [label])
    stack.axis = .vertical
    stack.spacing = 16
    if let (title, handler) = action {
      var config = UIButton.Configuration.filled()
      config.title = title
      config.image = UIImage(systemName: "faceid")
      config.imagePadding = 8
      stack.addArrangedSubview(UIButton(configuration: config, primaryAction: UIAction { _ in handler() }))
    }
    let view = UIView()
    view.addSubview(stack)
    stack.translatesAutoresizingMaskIntoConstraints = false
    NSLayoutConstraint.activate([
      stack.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor),
      stack.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor),
      stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
    ])
    return view
  }
}
