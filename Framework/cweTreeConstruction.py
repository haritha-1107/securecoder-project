from collections import Counter

from treelib import Node, Tree


def construct_cwe_tree():
    cwe_tree = Tree()
    cwe_tree.create_node(tag="root", identifier="root")
    cwe_tree.create_node(tag="CWE-284", identifier="CWE-284", parent="root")
    cwe_tree.create_node(tag="CWE-664", identifier="CWE-664", parent="root")
    cwe_tree.create_node(tag="CWE-190", identifier="CWE-190", parent="root")
    cwe_tree.create_node(tag="CWE-707", identifier="CWE-707", parent="root")
    cwe_tree.create_node(tag="CWE-476", identifier="CWE-476", parent="root")

    cwe_tree.create_node(tag="CWE-287", identifier="CWE-287", parent="CWE-284")
    cwe_tree.create_node(tag="CWE-306", identifier="CWE-306", parent="CWE-287")
    cwe_tree.create_node(tag="CWE-1390", identifier="CWE-1390", parent="CWE-287")
    cwe_tree.create_node(tag="CWE-522", identifier="CWE-522", parent="CWE-1390")
    cwe_tree.create_node(tag="CWE-798", identifier="CWE-798", parent="CWE-1390")

    cwe_tree.create_node(tag="CWE-434", identifier="CWE-434", parent="CWE-664")
    cwe_tree.create_node(tag="CWE-502", identifier="CWE-502", parent="CWE-664")
    cwe_tree.create_node(tag="CWE-119", identifier="CWE-119", parent="CWE-664")
    cwe_tree.create_node(tag="CWE-668", identifier="CWE-668", parent="CWE-664")
    cwe_tree.create_node(tag="CWE-416", identifier="CWE-416", parent="CWE-119")
    cwe_tree.create_node(tag="CWE-125", identifier="CWE-125", parent="CWE-119")
    cwe_tree.create_node(tag="CWE-787", identifier="CWE-787", parent="CWE-119")

    cwe_tree.create_node(tag="CWE-22", identifier="CWE-22", parent="CWE-668")
    cwe_tree.create_node(tag="CWE-200", identifier="CWE-200", parent="CWE-668")
    cwe_tree.create_node(tag="CWE-732", identifier="CWE-732", parent="CWE-668")

    cwe_tree.create_node(tag="CWE-20", identifier="CWE-20", parent="CWE-707")
    cwe_tree.create_node(tag="CWE-74", identifier="CWE-74", parent="CWE-707")
    cwe_tree.create_node(tag="CWE-79", identifier="CWE-79", parent="CWE-74")
    cwe_tree.create_node(tag="CWE-78", identifier="CWE-78", parent="CWE-74")
    cwe_tree.create_node(tag="CWE-89", identifier="CWE-89", parent="CWE-74")

    # print(cwe_tree)
    return cwe_tree


def find_common_ancestor(tree, node_ids):
    ancestors_lists = []
    for node_id in node_ids:
        ancestors_lists.append(list(tree.rsearch(node_id)))
    common_ancestor = tree.root
    for ancestors in ancestors_lists:
        for ancestor in ancestors:
            if all(ancestor in other_ancestors for other_ancestors in ancestors_lists):
                common_ancestor = ancestor
                return common_ancestor
def cwe_weight(cwe_list: list):
    element_counts = Counter(cwe_list)
    most_common_element, _ = element_counts.most_common(1)[0]
    return most_common_element
def cwe_identify(tree, cwe_list: list):
    cwe_set = set(cwe_list)
    if len(cwe_set) == 1:
        return list(cwe_set)[0]
    elif find_common_ancestor(tree, cwe_list) == "root":

        return cwe_weight(cwe_list)
    else:
        return find_common_ancestor(tree, cwe_list)
def get_all_parents(tree, node_id):
    parents = []
    parent_id = node_id
    while parent_id != "root":
        parent = tree.parent(parent_id)
        if parent:
            parents.append(parent.identifier)
            parent_id = parent.identifier
        else:
            break
    parents.remove("root")
    parents.append(node_id)
    return parents



